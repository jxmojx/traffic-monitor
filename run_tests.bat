@echo off
chcp 65001 >nul
setlocal
rem ============================================================
rem  进程流量监控 · 运行全部离线测试（304 个用例，无需管理员/Npcap）
rem
rem  等价于：make test        （装了 make 的机器）
rem          scripts\dev.ps1 test （PowerShell）
rem ============================================================
cd /d "%~dp0"
echo ============================================================
echo  离线测试：不需要管理员权限、不需要 Npcap、不产生真实流量
echo ============================================================
python -m unittest discover -s tests -t . -v
set RC=%errorlevel%
echo.
if %RC%==0 (
  echo [通过] 全部用例通过
) else (
  echo [失败] 有用例未通过，退出码 %RC%
)
if not "%TM_NO_PAUSE%"=="1" pause
exit /b %RC%
