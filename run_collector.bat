@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
rem ============================================================
rem  进程流量监控 · 后台采集服务启动脚本
rem
rem  为什么需要这个脚本：
rem    * 真实抓包必须提权（Npcap 需要访问网卡驱动），用普通命令行
rem      启动会只拿到"抓包不可用"的状态；
rem    * 提权后工作目录会变成 System32，必须先把 cwd 切回项目根目录，
rem      否则 config.json / traffic.db / logs 全会跑到别的地方去。
rem ============================================================
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [错误] 找不到 python，请先安装 Python 3.9+ 并加入 PATH。
  pause & exit /b 1
)

rem ---- 检查管理员权限：没有就自我提权 -------------------------------
net session >nul 2>nul
if errorlevel 1 (
  echo 需要管理员权限（抓包与防火墙控制）。正在申请提权...
  powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"%~f0\"' -Verb RunAs"
  exit /b
)

echo ============================================================
echo  进程流量监控 · 采集服务（管理员）
echo ============================================================
python collector\main.py %*
echo.
echo 采集服务已退出，退出码 %errorlevel%
pause
