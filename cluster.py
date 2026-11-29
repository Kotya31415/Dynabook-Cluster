#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cluster.py — 管理者権限なしで動く、純Pythonの学習用クラスター

設計方針（なぜ管理者権限なしで動くか）:
  - インストール不要の単一ファイル。Python 本体さえユーザーフォルダに
    入っていれば動く（python.org の通常インストール / winget の
    ユーザーインストールは管理者権限なしで可能）。
  - ワーカー（タブレット）はコーディネーターへ「外向き」に接続するだけ。
    タブレット側で待ち受けポートを開かないので、Windows ファイア
    ウォールの許可もサービス登録も不要。
  - MPI の代わりに TCP ソケット + 独自の仕事割り当てで分散する。
    MS-MPI は smpd サービスの登録に管理者が必要なため不採用。

使い方:
  コーディネーター（ProDesk や G16 など、自分で管理できるPCで）:
      python cluster.py coordinator [--port 8760]
      起動後、コンソールでコマンドを打つ:
          workers            接続中のワーカー一覧
          pi 100000000       モンテカルロで円周率（疎通・速度確認）
          heat 128 128 500   2次元熱伝導（領域分割＋境界交換の練習）
          lbm 256 256 1000   格子ボルツマン法 Shan-Chen（液滴）
          sweep sim.py args.txt  スクリプトを配布し、引数ファイルの
                                 各行を1タスクとして全台で実行（ジョブ投入）
          cmds jobs.txt      コマンドファイルの各行を1タスクとして実行
          quit               終了

  ワーカー（各タブレットで）:
      python cluster.py worker --host <コーディネーターのIP>

  自動実行（テスト用）:
      python cluster.py coordinator --expect 3 --auto "pi 3000000"

認証（v2.2〜）: 接続時に共通鍵（cluster.key）で相互認証し、全メッセージに
HMAC 署名を付ける。鍵は親の初回起動時に自動生成されるので、そのファイルを
各タブレットのフォルダにコピーすること。全台が同じ鍵・同じ版でないと
接続できない。暗号化はしていない（盗聴は防げない）ので、部外者のいる
ネットワークでは自前ルーター等で閉じた環境にするのが望ましい。
"""

import argparse
import glob
import hashlib
import hmac
import math
import os
import pickle
import random
import secrets
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time

try:
    import numpy as np
except ImportError:
    np = None

DEFAULT_PORT = 8760
_HEADER = struct.Struct(">I")


# ---------------------------------------------------------------------------
# 共通鍵認証（v2.2〜）
#   - 接続直後に、pickle を一切使わない生バイト列で相互チャレンジ応答を行う。
#     鍵を持たない相手は pickle の復元処理に到達できない（＝コード実行の穴を塞ぐ）。
#   - 以後の全メッセージに HMAC-SHA256 の署名を付け、検証してから復元する。
#   - 暗号化はしない（盗聴は防げない。防ぐのは部外者の接続と偽の親）。
# ---------------------------------------------------------------------------

_MAGIC = b"CLST1"
_KEY = None  # bytes: 共有シークレットから導出した HMAC 鍵


class AuthError(Exception):
    pass


def _set_key(secret_text):
    global _KEY
    _KEY = hashlib.sha256(secret_text.strip().encode("utf-8")).digest()


def _tag(data):
    return hmac.new(_KEY, data, hashlib.sha256).digest()


def _default_key_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "cluster.key")


def _read_key_file(path):
    env = os.environ.get("CLUSTER_KEY")
    if env:
        return env.strip()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    return None


def _coordinator_key(path):
    """親用: 鍵が無ければ生成してファイルに保存する。(secret, created) を返す。"""
    secret = _read_key_file(path)
    if secret:
        return secret, False
    secret = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(secret + "\n")
    return secret, True


def _auth_as_coordinator(conn):
    conn.settimeout(10)
    try:
        if _recv_exact(conn, len(_MAGIC)) != _MAGIC:
            raise AuthError("プロトコルが一致しません")
        nonce_w = _recv_exact(conn, 32)
        nonce_c = secrets.token_bytes(32)
        conn.sendall(nonce_c + _tag(b"coord:" + nonce_w))
        tag = _recv_exact(conn, 32)
        if not hmac.compare_digest(tag, _tag(b"work:" + nonce_c)):
            raise AuthError("ワーカーの署名が一致しません")
    finally:
        conn.settimeout(None)


def _auth_as_worker(sock):
    sock.settimeout(15)
    try:
        nonce_w = secrets.token_bytes(32)
        sock.sendall(_MAGIC + nonce_w)
        resp = _recv_exact(sock, 64)
        nonce_c, tag = resp[:32], resp[32:]
        if not hmac.compare_digest(tag, _tag(b"coord:" + nonce_w)):
            raise AuthError("コーディネーターの署名が一致しません（偽の親の可能性）")
        sock.sendall(_tag(b"work:" + nonce_c))
    finally:
        sock.settimeout(None)


# ---------------------------------------------------------------------------
# 通信ヘルパー（4バイト長さプレフィックス + pickle + HMAC署名）
# ---------------------------------------------------------------------------

def send_msg(sock, obj):
    data = pickle.dumps(obj, protocol=4)
    if _KEY is not None:
        data = data + _tag(data)
    sock.sendall(_HEADER.pack(len(data)) + data)


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("接続が切れました")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock):
    (n,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    raw = _recv_exact(sock, n)
    if _KEY is not None:
        if n <= 32:
            raise AuthError("メッセージが短すぎます")
        data, tag = raw[:-32], raw[-32:]
        if not hmac.compare_digest(tag, _tag(data)):
            raise AuthError("メッセージの署名が一致しません")
        raw = data
    return pickle.loads(raw)


# ---------------------------------------------------------------------------
# ジョブ1: モンテカルロ円周率（標準ライブラリのみ）
# ---------------------------------------------------------------------------

def pi_chunk(n, seed):
    rng = random.Random(seed)
    inside = 0
    for _ in range(n):
        x = rng.random()
        y = rng.random()
        if x * x + y * y <= 1.0:
            inside += 1
    return inside


# ---------------------------------------------------------------------------
# ジョブ2: 2次元熱伝導（numpy、領域分割の練習）
#   場 u[y, x] を x 方向にスラブ分割する。y 方向は周期境界、
#   x 方向も周期境界（右端ワーカーの境界が左端ワーカーへ回る）。
# ---------------------------------------------------------------------------

class HeatSlab:
    ALPHA = 0.2  # 安定条件 alpha <= 0.25

    def __init__(self, slab):
        self.u = slab  # shape (ny, w)

    def boundary(self):
        return self.u[:, 0].copy(), self.u[:, -1].copy()

    def step(self, left_ghost, right_ghost):
        u = self.u
        padded = np.empty((u.shape[0], u.shape[1] + 2), dtype=u.dtype)
        padded[:, 0] = left_ghost
        padded[:, 1:-1] = u
        padded[:, -1] = right_ghost
        lap = (
            padded[:, :-2]
            + padded[:, 2:]
            + np.roll(padded, 1, axis=0)[:, 1:-1]
            + np.roll(padded, -1, axis=0)[:, 1:-1]
            - 4.0 * u
        )
        self.u = u + self.ALPHA * lap
        return self.boundary()


def heat_initial(nx, ny):
    yy, xx = np.mgrid[0:ny, 0:nx]
    cx, cy = nx / 2.0, ny / 2.0
    sigma = min(nx, ny) / 8.0
    return np.exp(-(((xx - cx) ** 2 + (yy - cy) ** 2) / (2.0 * sigma * sigma)))


# ---------------------------------------------------------------------------
# ジョブ3: 格子ボルツマン法 D2Q9 + Shan-Chen モデル（表面張力）
#   分布関数 f[i, y, x]（i=0..8）を x 方向にスラブ分割する。
#   1ステップは2フェーズ:
#     collide: 幽霊列の密度（力の計算に必要）を受け取り衝突する
#     stream : 衝突後の境界列を交換してから移流する
#   これにより直列計算と数学的に同じ更新になる。
# ---------------------------------------------------------------------------

CXi = [0, 1, 0, -1, 0, 1, -1, -1, 1]
CYi = [0, 0, 1, 0, -1, 1, 1, -1, -1]
W9L = [4.0 / 9.0] + [1.0 / 9.0] * 4 + [1.0 / 36.0] * 4
if np is not None:
    CX = np.array(CXi, dtype=float)
    CY = np.array(CYi, dtype=float)
    W9 = np.array(W9L)
else:
    # numpy が無い環境でも import で落ちないようにする（pi / sweep は動く。
    # heat / lbm は実行時に「numpy が入っていません」と案内する）
    CX = CY = W9 = None
CS2 = 1.0 / 3.0


def lbm_feq(rho, ux, uy):
    feq = np.empty((9,) + rho.shape, dtype=float)
    usqr = ux * ux + uy * uy
    for i in range(9):
        cu = CX[i] * ux + CY[i] * uy
        feq[i] = W9[i] * rho * (1.0 + 3.0 * cu + 4.5 * cu * cu - 1.5 * usqr)
    return feq


def lbm_psi(rho):
    # Shan-Chen のポテンシャル ψ(ρ) = 1 - exp(-ρ)
    return 1.0 - np.exp(-rho)


class LBMSlab:
    def __init__(self, f, tau=1.0, g=-5.0):
        self.f = f  # shape (9, ny, w)
        self.tau = tau
        self.g = g

    def rho(self):
        return self.f.sum(axis=0)

    def boundary_f(self):
        return self.f[:, :, 0].copy(), self.f[:, :, -1].copy()

    def collide(self, left_rho_ghost, right_rho_ghost):
        f = self.f
        ny, w = f.shape[1], f.shape[2]
        rho = self.rho()
        mx = (f * CX[:, None, None]).sum(axis=0)
        my = (f * CY[:, None, None]).sum(axis=0)
        ux = mx / rho
        uy = my / rho

        # Shan-Chen 力: 幽霊列を含めた ψ の場から計算する
        psi = lbm_psi(rho)
        psi_pad = np.empty((ny, w + 2), dtype=float)
        psi_pad[:, 0] = lbm_psi(left_rho_ghost)
        psi_pad[:, 1:-1] = psi
        psi_pad[:, -1] = lbm_psi(right_rho_ghost)
        fx = np.zeros((ny, w), dtype=float)
        fy = np.zeros((ny, w), dtype=float)
        for i in range(9):
            cx, cy = CXi[i], CYi[i]
            if cx == 0 and cy == 0:
                continue
            tmp = np.roll(psi_pad, -cy, axis=0) if cy != 0 else psi_pad
            if cx == 1:
                pn = tmp[:, 2:]
            elif cx == -1:
                pn = tmp[:, :w]
            else:
                pn = tmp[:, 1:-1]
            fx += W9[i] * pn * cx
            fy += W9[i] * pn * cy
        fx *= -self.g * psi
        fy *= -self.g * psi

        # 平衡速度を力でずらして衝突（Shan-Chen の標準形）
        ux_eq = ux + self.tau * fx / rho
        uy_eq = uy + self.tau * fy / rho
        feq = lbm_feq(rho, ux_eq, uy_eq)
        self.f = f - (f - feq) / self.tau
        return self.boundary_f()

    def stream(self, left_f_ghost, right_f_ghost):
        f = self.f
        ny, w = f.shape[1], f.shape[2]
        fpad = np.empty((9, ny, w + 2), dtype=float)
        fpad[:, :, 0] = left_f_ghost
        fpad[:, :, 1:-1] = f
        fpad[:, :, -1] = right_f_ghost
        out = np.empty_like(fpad)
        for i in range(9):
            cx, cy = CXi[i], CYi[i]
            a = fpad[i]
            if cy == 1:
                a = np.roll(a, 1, axis=0)
            elif cy == -1:
                a = np.roll(a, -1, axis=0)
            if cx == 1:
                b = np.empty_like(a)
                b[:, 1:] = a[:, :-1]
                b[:, 0] = a[:, 0]  # 端のゴミは切り捨てる
                a = b
            elif cx == -1:
                b = np.empty_like(a)
                b[:, :-1] = a[:, 1:]
                b[:, -1] = a[:, -1]
                a = b
            out[i] = a
        self.f = out[:, :, 1:-1]
        return self.boundary_f()


def lbm_initial(nx, ny, radius, rho_liq=2.6, rho_gas=0.3):
    yy, xx = np.mgrid[0:ny, 0:nx]
    r = np.sqrt((xx - nx / 2.0) ** 2 + (yy - ny / 2.0) ** 2)
    rho = rho_gas + (rho_liq - rho_gas) * 0.5 * (1.0 - np.tanh((r - radius) / 1.5))
    zero = np.zeros_like(rho)
    return lbm_feq(rho, zero, zero), rho


def lbm_pressure(rho, g=-5.0):
    # Shan-Chen の状態方程式 p = ρ cs^2 + (G cs^2 / 2) ψ(ρ)^2
    return rho * CS2 + (g * CS2 / 2.0) * lbm_psi(rho) ** 2


# ---------------------------------------------------------------------------
# 出力ヘルパー
# ---------------------------------------------------------------------------

def save_pgm(path, field):
    lo, hi = float(field.min()), float(field.max())
    if hi - lo < 1e-12:
        hi = lo + 1.0
    img = ((field - lo) / (hi - lo) * 255.0).astype(np.uint8)
    ny, nx = img.shape
    with open(path, "wb") as fh:
        fh.write(b"P5\n%d %d\n255\n" % (nx, ny))
        fh.write(img.tobytes())


# ---------------------------------------------------------------------------
# ワーカー（タブレット側）
# ---------------------------------------------------------------------------

class Worker:
    def __init__(self, host, port, name, key_path=None):
        self.host = host
        self.port = port
        self.name = name
        self.key_path = key_path or _default_key_path()
        self.solver = None
        # ジョブ投入で配られたスクリプトや成果物を置く作業フォルダ
        # （1台で複数ワーカーを起動しても混ざらないよう、プロセスごとに分ける）
        base = os.path.dirname(os.path.abspath(__file__))
        safe = "".join(c if (c.isalnum() or c in "-_") else "_" for c in name)
        self.workdir = os.path.join(base, "cluster-work", safe)
        os.makedirs(self.workdir, exist_ok=True)

    def run_forever(self):
        while True:
            try:
                if self._session():
                    return  # bye を受けたら終了する
            except AuthError as exc:
                print(f"[worker] 認証できません: {exc}", flush=True)
                print("[worker] 親の cluster.key をこのフォルダにコピーしてください。"
                      "10秒後に再試行します…", flush=True)
                self.solver = None
                time.sleep(10)
            except (ConnectionError, OSError) as exc:
                print(f"[worker] 切断されました（{exc}）。3秒後に再接続します…", flush=True)
                self.solver = None
                time.sleep(3)
            except Exception as exc:  # 想定外でもワーカー自体は死なせない
                print(f"[worker] 予期しないエラー（{exc}）。5秒後に再接続します…", flush=True)
                self.solver = None
                time.sleep(5)

    def _session(self):
        secret = _read_key_file(self.key_path)
        if not secret:
            raise AuthError("cluster.key が見つかりません")
        _set_key(secret)
        sock = socket.create_connection((self.host, self.port), timeout=30)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        _auth_as_worker(sock)  # 親の真正性を確認してから pickle を使う
        send_msg(sock, {"type": "register", "name": self.name,
                        "cores": os.cpu_count() or 1,
                        "numpy": np is not None})
        print(f"[worker] コーディネーター {self.host}:{self.port} に接続しました"
              f"（名前: {self.name}）", flush=True)
        try:
            while True:
                try:
                    msg = recv_msg(sock)
                except ImportError:
                    # numpy 入りのジョブデータは、numpy が無いと
                    # メッセージ自体を復元できない（ModuleNotFoundError）。
                    # ここで切断すれば親はジョブを中止でき、
                    # ワーカーは再接続して残れる。
                    print("[worker] numpy が必要なジョブを受けましたが、この"
                          "タブレットには numpy が入っていません。"
                          "「pip install numpy」を実行してください", flush=True)
                    return False
                reply = self._handle(msg)
                if reply is not None:
                    send_msg(sock, reply)
                if msg.get("type") == "bye":
                    print("[worker] 終了指示を受けました", flush=True)
                    return True
        finally:
            sock.close()
        return False

    def _need_numpy(self):
        if np is None:
            return {"type": "error",
                    "msg": "numpy が入っていません。pip install numpy を実行してください"}
        return None

    def _handle(self, msg):
        t = msg.get("type")
        if t == "ping":
            return {"type": "pong"}
        if t == "pi":
            inside = pi_chunk(msg["n"], msg["seed"])
            return {"type": "pi_result", "inside": inside, "n": msg["n"]}
        if t == "init_heat":
            err = self._need_numpy()
            if err:
                return err
            self.solver = HeatSlab(np.array(msg["slab"]))
            return {"type": "ready"}
        if t == "heat_step":
            left, right = self.solver.step(np.array(msg["left"]), np.array(msg["right"]))
            return {"type": "boundary", "left": left, "right": right}
        if t == "init_lbm":
            err = self._need_numpy()
            if err:
                return err
            self.solver = LBMSlab(np.array(msg["f"]), tau=msg["tau"], g=msg["g"])
            return {"type": "ready"}
        if t == "lbm_collide":
            left, right = self.solver.collide(np.array(msg["left_rho"]),
                                              np.array(msg["right_rho"]))
            return {"type": "boundary_f", "left": left, "right": right}
        if t == "lbm_stream":
            left, right = self.solver.stream(np.array(msg["left_f"]),
                                             np.array(msg["right_f"]))
            return {"type": "boundary_f", "left": left, "right": right}
        if t == "collect_heat":
            return {"type": "slab", "data": self.solver.u}
        if t == "collect_lbm":
            return {"type": "slab", "data": self.solver.f}
        if t == "put_file":
            # 親から配られたファイル（スクリプト等）を作業フォルダに置く
            name = os.path.basename(msg["name"])
            if not name or name in (".", ".."):
                return {"type": "error", "msg": "不正なファイル名です"}
            with open(os.path.join(self.workdir, name), "wb") as fh:
                fh.write(msg["data"])
            return {"type": "file_ok"}
        if t == "task":
            return self._run_task(msg)
        if t == "bye":
            return None
        return {"type": "error", "msg": f"未知のメッセージ: {t}"}

    def _run_task(self, msg):
        # ジョブ投入: 親から受け取ったコマンドを作業フォルダで実行する
        argv = list(msg["argv"])
        if argv and argv[0] in ("python", "python3"):
            argv[0] = sys.executable  # このワーカーの Python で確実に実行する
        patterns = msg.get("outputs", [])

        def snapshot():
            snap = {}
            for pattern in patterns:
                for path in glob.glob(os.path.join(self.workdir, pattern)):
                    try:
                        st = os.stat(path)
                        snap[path] = (st.st_mtime_ns, st.st_size)
                    except OSError:
                        pass
            return snap

        before = snapshot()  # 前タスクの成果物と区別するための実行前スナップショット
        # 子プロセスの入出力は UTF-8 に固定する。Windows の既定（cp932）の
        # ままだと、スクリプト側の print に cp932 で書けない文字（· など）が
        # あっただけで UnicodeEncodeError で落ちるため。
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        try:
            proc = subprocess.run(
                argv, cwd=self.workdir, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=msg.get("timeout"), env=env,
            )
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        except Exception as exc:  # 起動失敗（ファイルなし等）も結果として返す
            rc, out, err = -1, "", f"{type(exc).__name__}: {exc}"
        outputs = {}
        total = 0
        after = snapshot()
        for path, sig in after.items():
            if before.get(path) == sig:
                continue  # このタスクで作られた/更新されたファイルだけ回収する
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            total += len(data)
            if total <= 20 * 1024 * 1024:  # 回収は合計20MBまで
                outputs[os.path.basename(path)] = data
        return {"type": "task_result", "id": msg["id"], "rc": rc,
                "stdout": out[-200_000:], "stderr": err[-200_000:],
                "outputs": outputs}


# ---------------------------------------------------------------------------
# コーディネーター（管理できるPC側）
# ---------------------------------------------------------------------------

class Coordinator:
    def __init__(self, port):
        self.port = port
        self.workers = []  # [{"name":..., "conn":...}]
        self.lock = threading.Lock()

    # -- 接続管理 ---------------------------------------------------------
    def serve_background(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.port))
        srv.listen(64)
        print(f"[coordinator] ポート {self.port} でワーカーの接続を待っています", flush=True)

        def accept_loop():
            while True:
                try:
                    conn, addr = srv.accept()
                except OSError:
                    return
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    _auth_as_coordinator(conn)  # 鍵の確認が済むまで pickle は読まない
                    reg = recv_msg(conn)
                except AuthError as exc:
                    print(f"[coordinator] 認証失敗の接続を拒否しました: "
                          f"{addr[0]}（{exc}）", flush=True)
                    conn.close()
                    continue
                except (ConnectionError, OSError):
                    conn.close()
                    continue
                name = f"{reg.get('name', 'worker')}@{addr[0]}"
                with self.lock:
                    self.workers.append({"name": name, "conn": conn,
                                         "numpy": bool(reg.get("numpy"))})
                print(f"[coordinator] ワーカー接続: {name}"
                      f"（現在 {len(self.workers)} 台）", flush=True)

        threading.Thread(target=accept_loop, daemon=True).start()

    def snapshot(self):
        with self.lock:
            return list(self.workers)

    def _drop(self, wk):
        with self.lock:
            if wk in self.workers:
                self.workers.remove(wk)
        try:
            wk["conn"].close()
        except OSError:
            pass

    def _prune(self):
        """ping に答えない（＝切断済みの）ワーカーを一覧から外す。"""
        for wk in self.snapshot():
            alive = False
            try:
                wk["conn"].settimeout(2.0)
                send_msg(wk["conn"], {"type": "ping"})
                rep = recv_msg(wk["conn"])
                alive = rep.get("type") == "pong"
            except Exception:
                alive = False
            finally:
                try:
                    wk["conn"].settimeout(None)
                except OSError:
                    pass
            if not alive:
                self._drop(wk)
                print(f"[coordinator] 切断済みワーカーを除外しました: {wk['name']}",
                      flush=True)

    def _send_all(self, targets, msg_fn):
        for i, wk in enumerate(targets):
            send_msg(wk["conn"], msg_fn(i))

    def _recv_all(self, targets):
        replies = []
        for wk in targets:
            rep = recv_msg(wk["conn"])
            if rep.get("type") == "error":
                raise RuntimeError(f"{wk['name']}: {rep.get('msg')}")
            replies.append(rep)
        return replies

    # -- ジョブ: 円周率 ----------------------------------------------------
    def run_pi(self, total):
        targets = self.snapshot()
        if not targets:
            print("ワーカーが接続していません")
            return
        chunk = max(10000, total // (len(targets) * 8))
        state = {"next": 0, "inside": 0, "done": 0}
        lock = threading.Lock()
        t0 = time.time()

        def work(wk):
            while True:
                with lock:
                    if state["next"] >= total:
                        return
                    n = min(chunk, total - state["next"])
                    seed = 1234567 + state["next"]
                    state["next"] += n
                send_msg(wk["conn"], {"type": "pi", "n": n, "seed": seed})
                rep = recv_msg(wk["conn"])
                with lock:
                    state["inside"] += rep["inside"]
                    state["done"] += rep["n"]

        threads = [threading.Thread(target=work, args=(wk,)) for wk in targets]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        dt = time.time() - t0
        est = 4.0 * state["inside"] / state["done"]
        print(f"π ≈ {est:.6f}（真値との差 {abs(est - math.pi):.6f}）"
              f" / {state['done']:,} サンプル / {dt:.1f} 秒"
              f" / {state['done'] / dt:,.0f} サンプル毎秒"
              f" / ワーカー {len(targets)} 台", flush=True)

    # -- ジョブ投入（スパコンのジョブ配列に相当） --------------------------
    # プログラムは書き換えない。親が「タスク（コマンド）の列」を配り、
    # 空いているワーカーから順に実行して結果を回収する。
    def _run_tasks(self, tasks, label, outputs=("result*.txt", "*.csv")):
        targets = self.snapshot()
        if not targets:
            print("ワーカーが接続していません")
            return
        stamp = time.strftime("%Y%m%d-%H%M%S")
        outdir = os.path.join("results", f"{label}-{stamp}")
        os.makedirs(outdir, exist_ok=True)
        state = {"next": 0, "done": 0, "ok": 0, "fail": 0}
        per_worker = {wk["name"]: 0 for wk in targets}
        lock = threading.Lock()
        t0 = time.time()

        def work(wk):
            while True:
                with lock:
                    if state["next"] >= len(tasks):
                        return
                    idx = state["next"]
                    state["next"] += 1
                send_msg(wk["conn"], {"type": "task", "id": idx,
                                      "argv": tasks[idx],
                                      "outputs": list(outputs)})
                rep = recv_msg(wk["conn"])
                with lock:
                    state["done"] += 1
                    per_worker[wk["name"]] += 1
                    if rep["rc"] == 0:
                        state["ok"] += 1
                    else:
                        state["fail"] += 1
                    done = state["done"]
                base = os.path.join(outdir, f"task_{idx:04d}")
                with open(base + ".out", "w", encoding="utf-8") as fh:
                    fh.write(rep["stdout"])
                if rep["stderr"]:
                    with open(base + ".err", "w", encoding="utf-8") as fh:
                        fh.write(rep["stderr"])
                for name, data in rep["outputs"].items():
                    safe = os.path.basename(name)
                    with open(base + "__" + safe, "wb") as fh:
                        fh.write(data)
                if rep["rc"] != 0:
                    print(f"  task {idx} 失敗（rc={rep['rc']}）: "
                          f"{' '.join(tasks[idx])}", flush=True)
                elif done % 10 == 0 or done == len(tasks):
                    print(f"  {label}: {done}/{len(tasks)} タスク完了", flush=True)

        threads = [threading.Thread(target=work, args=(wk,)) for wk in targets]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        dt = time.time() - t0
        print(f"{label} 完了: {len(tasks)} タスク / 成功 {state['ok']} / "
              f"失敗 {state['fail']} / {dt:.1f} 秒 → {outdir}", flush=True)
        for name, cnt in per_worker.items():
            if cnt:
                print(f"  {name}: {cnt} タスク", flush=True)

    def run_sweep(self, script, args_file):
        # スクリプトを全ワーカーに配り、引数ファイルの各行を1タスクとして実行
        targets = self.snapshot()
        if not targets:
            print("ワーカーが接続していません")
            return
        with open(script, "rb") as fh:
            data = fh.read()
        name = os.path.basename(script)
        self._send_all(targets, lambda i: {"type": "put_file", "name": name, "data": data})
        self._recv_all(targets)
        tasks = []
        with open(args_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    tasks.append(["python", name] + shlex.split(line))
        if not tasks:
            print("引数ファイルにタスクがありません")
            return
        print(f"sweep: {name} を {len(tasks)} タスクで実行します", flush=True)
        self._run_tasks(tasks, "sweep")

    def run_cmds(self, cmds_file):
        # コマンドファイルの各行を、そのまま1タスクとして実行する
        tasks = []
        with open(cmds_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    tasks.append(shlex.split(line))
        if not tasks:
            print("コマンドファイルにタスクがありません")
            return
        print(f"cmds: {len(tasks)} タスクを実行します", flush=True)
        self._run_tasks(tasks, "cmds")

    # -- 領域分割ジョブ共通 -------------------------------------------------
    def _split(self, nx, k):
        widths = [nx // k + (1 if i < nx % k else 0) for i in range(k)]
        starts = []
        s = 0
        for w in widths:
            starts.append(s)
            s += w
        return widths, starts

    @staticmethod
    def _host_of(wk_name):
        # コーディネーター側のワーカー名は「名前@IP」。
        # @ の後ろがタブレットの IP なので、それがホストの識別子になる
        # （学校イメージでホスト名が全台同じでも IP は別なので区別できる）。
        return wk_name.rsplit("@", 1)[-1]

    def _pick_workers(self, nx, need_numpy=False):
        # heat / lbm は領域分割＋毎ステップの境界交換なので、1台の
        # 複数プロセスに細切れにすると通信待ちが増えるだけ。タブレット
        # ごとに先頭の1プロセスだけを使う（pi / sweep は全プロセス使う）。
        # need_numpy のときは、numpy 入りのワーカーだけを候補にする
        # （無いワーカーに送るとデータ自体が復元できず落ちるため）。
        seen, picked = set(), []
        for wk in self.snapshot():
            if need_numpy and not wk.get("numpy"):
                continue
            host = self._host_of(wk["name"])
            if host in seen:
                continue
            seen.add(host)
            picked.append(wk)
        if not picked:
            if need_numpy and self.snapshot():
                print("numpy 入りのワーカーがいません。使うタブレットで"
                      "「pip install numpy」を実行してから、ワーカーを"
                      "起動し直してください")
            else:
                print("ワーカーが接続していません")
            return None
        return picked[: min(len(picked), nx)]

    # -- ジョブ: 熱伝導 ------------------------------------------------------
    def run_heat(self, nx, ny, steps):
        if np is None:
            print("コーディネーター側にも numpy が必要です")
            return
        targets = self._pick_workers(nx, need_numpy=True)
        if targets is None:
            return
        k = len(targets)
        widths, starts = self._split(nx, k)
        field = heat_initial(nx, ny)
        t0 = time.time()
        self._send_all(targets, lambda i: {
            "type": "init_heat",
            "slab": field[:, starts[i]:starts[i] + widths[i]],
        })
        self._recv_all(targets)
        bounds = [(field[:, starts[i]].copy(), field[:, starts[i] + widths[i] - 1].copy())
                  for i in range(k)]
        for s in range(steps):
            self._send_all(targets, lambda i: {
                "type": "heat_step",
                "left": bounds[(i - 1) % k][1],
                "right": bounds[(i + 1) % k][0],
            })
            reps = self._recv_all(targets)
            bounds = [(r["left"], r["right"]) for r in reps]
            if (s + 1) % max(1, steps // 5) == 0:
                print(f"  heat: {s + 1}/{steps} ステップ", flush=True)
        self._send_all(targets, lambda i: {"type": "collect_heat"})
        reps = self._recv_all(targets)
        out = np.concatenate([r["data"] for r in reps], axis=1)
        np.save("heat_result.npy", out)
        save_pgm("heat_result.pgm", out)
        print(f"heat 完了: {nx}x{ny} / {steps} ステップ / ワーカー {k} 台"
              f" / {time.time() - t0:.1f} 秒 / 最大値 {out.max():.4f}"
              f" → heat_result.npy, heat_result.pgm", flush=True)

    # -- ジョブ: LBM ---------------------------------------------------------
    def run_lbm(self, nx, ny, steps, radius):
        if np is None:
            print("コーディネーター側にも numpy が必要です")
            return
        targets = self._pick_workers(nx, need_numpy=True)
        if targets is None:
            return
        k = len(targets)
        widths, starts = self._split(nx, k)
        tau, g = 1.0, -5.0
        f0, rho0 = lbm_initial(nx, ny, radius)
        mass0 = float(rho0.sum())
        t0 = time.time()
        self._send_all(targets, lambda i: {
            "type": "init_lbm",
            "f": f0[:, :, starts[i]:starts[i] + widths[i]],
            "tau": tau, "g": g,
        })
        self._recv_all(targets)
        bounds = [(f0[:, :, starts[i]].copy(), f0[:, :, starts[i] + widths[i] - 1].copy())
                  for i in range(k)]
        for s in range(steps):
            # フェーズ1: 衝突（幽霊列は密度だけ送る）
            self._send_all(targets, lambda i: {
                "type": "lbm_collide",
                "left_rho": bounds[(i - 1) % k][1].sum(axis=0),
                "right_rho": bounds[(i + 1) % k][0].sum(axis=0),
            })
            reps = self._recv_all(targets)
            collided = [(r["left"], r["right"]) for r in reps]
            # フェーズ2: 移流（衝突後の境界列を交換）
            self._send_all(targets, lambda i: {
                "type": "lbm_stream",
                "left_f": collided[(i - 1) % k][1],
                "right_f": collided[(i + 1) % k][0],
            })
            reps = self._recv_all(targets)
            bounds = [(r["left"], r["right"]) for r in reps]
            if (s + 1) % max(1, steps // 5) == 0:
                print(f"  lbm: {s + 1}/{steps} ステップ", flush=True)
        self._send_all(targets, lambda i: {"type": "collect_lbm"})
        reps = self._recv_all(targets)
        f = np.concatenate([r["data"] for r in reps], axis=2)
        rho = f.sum(axis=0)
        np.save("lbm_rho.npy", rho)
        save_pgm("lbm_rho.pgm", rho)
        mass1 = float(rho.sum())
        rho_in = float(rho[ny // 2 - 2:ny // 2 + 3, nx // 2 - 2:nx // 2 + 3].mean())
        rho_out = float(np.concatenate([
            rho[:5, :5].ravel(), rho[:5, -5:].ravel(),
            rho[-5:, :5].ravel(), rho[-5:, -5:].ravel()]).mean())
        dp = float(lbm_pressure(rho_in, g) - lbm_pressure(rho_out, g))
        print(f"lbm 完了: {nx}x{ny} / {steps} ステップ / ワーカー {k} 台"
              f" / {time.time() - t0:.1f} 秒", flush=True)
        print(f"  液滴内 ρ ≈ {rho_in:.3f} / 外側 ρ ≈ {rho_out:.3f}"
              f" / Δp ≈ {dp:.4f}（状態方程式からの概算値）", flush=True)
        print(f"  質量: {mass0:.1f} → {mass1:.1f}"
              f"（変化 {100.0 * (mass1 - mass0) / mass0:+.3f}%）"
              f" → lbm_rho.npy, lbm_rho.pgm", flush=True)

    # -- コマンド解釈 ---------------------------------------------------------
    def run_command(self, line):
        parts = line.strip().split()
        if not parts:
            return True
        cmd, args = parts[0], parts[1:]
        try:
            if cmd in ("pi", "heat", "lbm", "sweep", "cmds"):
                self._prune()  # 切断済みワーカーを配ってから始める
            if cmd == "workers":
                self._prune()
                snap = self.snapshot()
                hosts = {self._host_of(wk["name"]) for wk in snap}
                for wk in snap:
                    tag = "" if wk.get("numpy") else "（numpy なし）"
                    print(f"  - {wk['name']}{tag}")
                print(f"合計 {len(snap)} プロセス（{len(hosts)} 台）")
            elif cmd == "pi":
                self.run_pi(int(args[0]) if args else 10_000_000)
            elif cmd == "heat":
                nx = int(args[0]) if len(args) > 0 else 128
                ny = int(args[1]) if len(args) > 1 else 128
                steps = int(args[2]) if len(args) > 2 else 500
                self.run_heat(nx, ny, steps)
            elif cmd == "lbm":
                nx = int(args[0]) if len(args) > 0 else 256
                ny = int(args[1]) if len(args) > 1 else 256
                steps = int(args[2]) if len(args) > 2 else 1000
                radius = float(args[3]) if len(args) > 3 else min(nx, ny) / 5.0
                self.run_lbm(nx, ny, steps, radius)
            elif cmd == "sweep":
                if len(args) < 2:
                    print("使い方: sweep <スクリプト> <引数ファイル>")
                else:
                    self.run_sweep(args[0], args[1])
            elif cmd == "cmds":
                if len(args) < 1:
                    print("使い方: cmds <コマンドファイル>")
                else:
                    self.run_cmds(args[0])
            elif cmd in ("quit", "exit"):
                return False
            else:
                print(f"未知のコマンド: {cmd}（workers / pi / heat / lbm / sweep / cmds / quit）")
        except (RuntimeError, ConnectionError, OSError) as exc:
            print(f"ジョブを中止しました: {exc}")
            self._prune()
        return True


# ---------------------------------------------------------------------------
# エントリポイント
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="管理者権限なしで動く純Pythonクラスター")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_coord = sub.add_parser("coordinator")
    p_coord.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_coord.add_argument("--key", default=None,
                         help="共通鍵ファイル（省略時: cluster.py と同じフォルダの cluster.key）")
    p_coord.add_argument("--expect", type=int, default=0,
                         help="--auto 実行前に待つワーカー数")
    p_coord.add_argument("--auto", type=str, default=None,
                         help="指定コマンドを1回実行して終了する")

    p_worker = sub.add_parser("worker")
    p_worker.add_argument("--host", required=True, help="コーディネーターのIPアドレス")
    p_worker.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_worker.add_argument("--key", default=None,
                          help="共通鍵ファイル（省略時: cluster.py と同じフォルダの cluster.key）")
    p_worker.add_argument("--name", default=None)

    args = parser.parse_args()

    if args.mode == "worker":
        name = args.name or f"{socket.gethostname()}-{os.getpid()}"
        Worker(args.host, args.port, name, key_path=args.key).run_forever()
        return

    key_path = args.key or _default_key_path()
    secret, created = _coordinator_key(key_path)
    _set_key(secret)
    if created:
        print(f"[coordinator] 共通鍵を生成しました: {key_path}", flush=True)
        print("[coordinator] この cluster.key を、各タブレットの "
              "dynabook-cluster フォルダにコピーしてください", flush=True)
    else:
        print(f"[coordinator] 共通鍵認証あり（{key_path}）", flush=True)
    coord = Coordinator(args.port)
    coord.serve_background()
    if args.auto:
        print(f"[coordinator] ワーカー {args.expect} 台の接続を待ちます…", flush=True)
        while len(coord.snapshot()) < args.expect:
            time.sleep(0.5)
        time.sleep(1.0)  # 登録直後の取りこぼし防止
        coord.run_command(args.auto)
        for wk in coord.snapshot():
            try:
                send_msg(wk["conn"], {"type": "bye"})
            except OSError:
                pass
        return

    print("コマンド: workers / pi N / heat NX NY STEPS / lbm NX NY STEPS [R] / sweep SCRIPT ARGS / cmds FILE / quit")
    while True:
        try:
            line = input("cluster> ")
        except (EOFError, KeyboardInterrupt):
            break
        if not coord.run_command(line):
            break
    for wk in coord.snapshot():
        try:
            send_msg(wk["conn"], {"type": "bye"})
        except OSError:
            pass


if __name__ == "__main__":
    main()
