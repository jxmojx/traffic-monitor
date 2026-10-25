<#
.SYNOPSIS
    把「进程流量监控」注册成 Windows 计划任务，实现开机自启。

.DESCRIPTION
    为什么用计划任务而不是 Windows 服务？
      * 本程序需要跟随"当前登录用户"的会话：抓包要读该用户的网卡流量，
        断网要拦该用户启动的进程，做成 SYSTEM 服务反而会看不到用户进程；
      * 计划任务可以勾选「使用最高权限运行」，等价于每次开机自动提权，
        不需要用户手动右键"以管理员身份运行"。

    注册两个任务：
      TMCollector  采集端（最高权限，抓包/断网必需）
      TMUi         Web 前端（普通权限即可）

.PARAMETER Action
    install（默认）| uninstall | status

.PARAMETER PythonExe
    指定解释器路径；默认用 PATH 里的 python。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action install
    powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action status
    powershell -ExecutionPolicy Bypass -File scripts\install_service.ps1 -Action uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet('install', 'uninstall', 'status')]
    [string]$Action = 'install',
    [string]$PythonExe = ''
)

$ErrorActionPreference = 'Stop'
$taskCollector = 'TMCollector'
$taskUi = 'TMUi'

# 项目根目录 = 本脚本上一级
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $root 'collector\main.py'))) {
    throw "未找到 collector\main.py，请确认脚本位于项目的 scripts\ 目录下（当前推断根目录：$root）"
}

if (-not $PythonExe) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw '找不到 python，请先安装 Python 3.9+ 或使用 -PythonExe 指定解释器路径' }
    $PythonExe = $cmd.Source
}
Write-Host "项目根目录 : $root"
Write-Host "Python     : $PythonExe"

function Get-TaskState([string]$name) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (-not $task) { return '未安装' }
    $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
    $last = if ($info -and $info.LastRunTime) { $info.LastRunTime } else { '从未运行' }
    return "已安装（状态：$($task.State)，上次运行：$last）"
}

function Remove-IfExists([string]$name) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "已删除任务 $name"
    }
}

switch ($Action) {
    'status' {
        Write-Host "`n$taskCollector : $(Get-TaskState $taskCollector)"
        Write-Host "$taskUi        : $(Get-TaskState $taskUi)"
        Write-Host "日志目录      : $root\logs"
        break
    }
    'uninstall' {
        Remove-IfExists $taskCollector
        Remove-IfExists $taskUi
        Write-Host '卸载完成（数据库与日志保留，未删除任何数据）'
        break
    }
    'install' {
        $isAdmin = ([Security.Principal.WindowsPrincipal] `
            [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            throw '注册计划任务需要管理员权限：请右键「以管理员身份运行」PowerShell 后重新执行'
        }

        Remove-IfExists $taskCollector
        Remove-IfExists $taskUi

        $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name

        # ---- 采集端：登录时启动，最高权限 ----
        $collectorArgs = "`"$root\collector\main.py`""
        $actionC = New-ScheduledTaskAction -Execute $PythonExe -Argument $collectorArgs -WorkingDirectory $root
        $triggerC = New-ScheduledTaskTrigger -AtLogOn -User $user
        $principalC = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        $settingsC = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -StartWhenAvailable `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $taskCollector -Action $actionC -Trigger $triggerC `
            -Principal $principalC -Settings $settingsC `
            -Description '进程流量监控 - 后台采集服务（抓包/端口映射/落库/规则）' | Out-Null
        Write-Host "已注册 $taskCollector（登录自启，最高权限）"

        # ---- 前端：登录时启动，普通权限 ----
        $uiArgs = "`"$root\ui\app.py`""
        $actionU = New-ScheduledTaskAction -Execute $PythonExe -Argument $uiArgs -WorkingDirectory $root
        $triggerU = New-ScheduledTaskTrigger -AtLogOn -User $user
        $principalU = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        $settingsU = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -StartWhenAvailable `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $taskUi -Action $actionU -Trigger $triggerU `
            -Principal $principalU -Settings $settingsU `
            -Description '进程流量监控 - Web 前端（只读 IPC，不抓包）' | Out-Null
        Write-Host "已注册 $taskUi（登录自启，普通权限）"

        Write-Host "`n立即启动一次以验证配置："
        Start-ScheduledTask -TaskName $taskCollector
        Start-Sleep -Seconds 3
        Start-ScheduledTask -TaskName $taskUi
        Start-Sleep -Seconds 2
        Write-Host "  $taskCollector : $(Get-TaskState $taskCollector)"
        Write-Host "  $taskUi        : $(Get-TaskState $taskUi)"
        Write-Host "`n浏览器打开 http://127.0.0.1:5000 查看页面；日志在 $root\logs"
        break
    }
}
