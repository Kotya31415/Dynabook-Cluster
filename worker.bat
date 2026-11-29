@echo off
chcp 65001 >nul
cd /d %~dp0
set /p HOST=コーディネーターのIPアドレスを入力してください（例: 192.168.3.179）: 
python cluster.py worker --host %HOST%
if errorlevel 1 py cluster.py worker --host %HOST%
pause
