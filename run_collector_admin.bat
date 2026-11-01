@echo off
chcp 65001 >nul
rem ============================================================
rem  以管理员身份启动真实抓包采集端（双击即可，自动弹 UAC）
rem  无管理员权限时会自动重新提权；抓包与断网必须管理员
rem ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo 正在请求管理员权限，请在弹窗中点「是」...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
echo 已获取管理员权限，启动采集端（真实抓包，端口 9527）...
where tm-collector >nul 2>&1
if %errorlevel%==0 (
    tm-collector --port 9527
) else (
    python collector\main.py --port 9527
)
pause
