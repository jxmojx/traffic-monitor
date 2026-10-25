@echo off
chcp 65001 >nul
rem ============================================================
rem  进程流量监控 · Web 前端启动脚本（不需要管理员权限）
rem ============================================================
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [错误] 找不到 python，请先安装 Python 3.9+ 并加入 PATH。
  pause & exit /b 1
)

echo ============================================================
echo  进程流量监控 · Web 前端
echo  浏览器打开 http://127.0.0.1:5000
echo ============================================================
python ui\app.py %*

if errorlevel 1 (
  echo.
  echo 前端异常退出。常见原因：
  echo   1. 5000 端口被占用 —— 改 config.json 里的 ui.port
  echo   2. 未安装 Flask   —— pip install -r requirements.txt
)
pause
