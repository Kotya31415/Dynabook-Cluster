@echo off
chcp 65001 >nul
cd /d %~dp0
set /p HOST=コーディネーターのIPアドレスを入力してください（例: 192.168.3.179）: 
set /p N=1台あたりのワーカー数（N5030は4コアなので通常は4）: 
if "%N%"=="" set N=4
for /l %%i in (1,1,%N%) do start "dynabook-worker-%%i" cmd /c "python cluster.py worker --host %HOST% --name %COMPUTERNAME%-%%i || py cluster.py worker --host %HOST% --name %COMPUTERNAME%-%%i"
echo %N% 個のワーカーを起動しました。コーディネーターで workers と打つと一覧が出ます。
echo 終わるときはコーディネーターで quit と打つと全ワーカーが一緒に終了します。
pause
