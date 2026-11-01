@echo off
chcp 65001 >nul
setlocal
rem ============================================================
rem  进程流量监控 · 演示模式（不需要管理员 / 不需要 Npcap）
rem
rem  用途：答辩机、评审老师电脑、CI 环境往往既没有 Npcap 也没有
rem  管理员权限。此模式用构造流量把「抓包 → 端口映射 → 聚合落库 →
rem  IPC → 页面」整条链路跑通，除了"包从哪来"之外全是真实代码。
rem ============================================================
cd /d "%~dp0"
echo ============================================================
echo  演示模式：构造流量，无需 Npcap / 管理员权限
echo  启动后另开一个窗口运行 run_ui.bat 即可看到数据
echo ============================================================

where tm-collector >nul 2>nul
if errorlevel 1 goto legacy
tm-collector --demo %*
goto done

:legacy
python collector\main.py --demo %*

:done
if not "%TM_NO_PAUSE%"=="1" pause
