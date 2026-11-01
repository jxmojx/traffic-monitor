@echo off
chcp 65001 >nul
rem ============================================================
rem  一键完成：管理员权限 + 真实抓包 + 开机自启注册
rem  用法：双击本文件，UAC 弹窗点「是」，等待执行完
rem  完成后重启电脑，再打开 http://127.0.0.1:5000 验收
rem ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo 正在请求管理员权限，请在弹窗中点「是」...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
set PY=E:\Toolware\py\python3.9\python.exe

echo ============================================================
echo [1/4] 停止已在运行的采集/前端进程（释放端口）
echo ============================================================
powershell -Command "Get-Process tm-collector,tm-ui -ErrorAction SilentlyContinue | Stop-Process -Force"
timeout /t 2 >nul

echo.
echo ============================================================
echo [2/4] 管理员身份复核 tm-doctor（管理员/Npcap 应 OK）
echo ============================================================
"%PY%" -m common.doctor
if %errorlevel% equ 2 (
    echo.
    echo [失败] 自检存在 FAIL 项，请先解决后再运行本脚本。
    pause
    exit /b 2
)

echo.
echo ============================================================
echo [3/4] 注册开机自启（真实采集 + 前端，立即启动）
echo ============================================================
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action install -Python "%PY%"
if %errorlevel% neq 0 (
    echo [失败] 自启注册失败，请看上方日志。
    pause
    exit /b %errorlevel%
)

echo.
echo ============================================================
echo [4/4] 验证自启项状态
echo ============================================================
powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action status

echo.
echo ============================================================
echo 全部完成！
echo   1. 现在浏览器打开 http://127.0.0.1:5000 看真实流量
echo   2. 重启电脑验证开机自启：shutdown /r /t 5
echo   3. 卸载自启用: scripts\install_service.ps1 -Action uninstall
echo ============================================================
pause
