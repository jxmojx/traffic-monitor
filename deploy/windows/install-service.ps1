<#
.SYNOPSIS
    把「进程流量监控助手」注册成 Windows 后台服务 / 注销服务。

.DESCRIPTION
    这是个控制台 Python 程序，Windows 服务管理器不能直接托管它，所以要包一层。
    脚本按可用性自动选择包装方式：

      1. NSSM（推荐）：https://nssm.cc — 能接管退出码、日志重定向、崩溃重启；
      2. 计划任务（无 NSSM 时的退路）：开机以最高权限启动，等效"后台常驻"。

    抓包需要 Npcap + 管理员权限，所以服务账号必须是管理员组的本地账户
    （SYSTEM 也可以，但 Npcap 驱动与用户态程序的交互在本机测试中以管理员账户最稳）。

.PARAMETER Action
    install | uninstall | status

.EXAMPLE
    # 以管理员身份打开 PowerShell
    pwsh deploy/windows/install-service.ps1 -Action install -Root D:\网络项目\traffic-monitor
    pwsh deploy/windows/install-service.ps1 -Action status
    pwsh deploy/windows/install-service.ps1 -Action uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet('install', 'uninstall', 'status')]
    [string]$Action = 'status',

    [string]$Root = (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))),
    [string]$Python,
    [int]$Port = 9527,
    [int]$WebPort = 5000,
    [string]$ServiceName = 'TrafficMonitor',
    [string]$WebServiceName = 'TrafficMonitorWeb',
    [string]$NssmPath = 'nssm'
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-Python {
    # 优先用显式的 -Python；否则用当前解释器（保证与 `python -m pip install -e .` 同一环境）
    if ($Python) { return (Resolve-Path $Python).Path }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw '找不到 python，请用 -Python 指定解释器绝对路径' }
    return $cmd.Source
}

function Get-Nssm {
    $cmd = Get-Command $NssmPath -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Show-Status {
    foreach ($name in @($ServiceName, $WebServiceName)) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($svc) {
            Write-Host ("[{0}] {1} / 启动类型 {2}" -f $name, $svc.Status, $svc.StartType) -ForegroundColor Green
        } else {
            Write-Host ("[{0}] 未安装" -f $name) -ForegroundColor DarkGray
        }
    }
    $task = Get-ScheduledTask -TaskName "$ServiceName*" -ErrorAction SilentlyContinue
    if ($task) { $task | Format-Table TaskName, State -AutoSize }
}

if ($Action -eq 'status') { Show-Status; return }
if (-not (Test-Admin)) { throw '需要管理员权限：请以"以管理员身份运行"的 PowerShell 执行' }

$pythonPath = Resolve-Python
$nssm = Get-Nssm
Write-Host ("解释器: {0}" -f $pythonPath)
Write-Host ("项目根: {0}" -f $Root)
if ($nssm) { Write-Host ("NSSM: {0}" -f $nssm) -ForegroundColor Green }
else { Write-Host '未找到 nssm，安装时退化为计划任务方式' -ForegroundColor Yellow }

$collectorArgs = @('-m', 'collector.main', '--port', $Port)
$webArgs = @('-m', 'ui.app', '--host', '127.0.0.1', '--port', $WebPort, '--ipc-port', $Port)

function Install-NssmService {
    param([string]$Name, [string[]]$AppArgs, [string]$Display)
    & $nssm stop $Name 2>$null | Out-Null
    & $nssm remove $Name confirm 2>$null | Out-Null
    & $nssm install $Name $pythonPath
    & $nssm set $Name AppParameters ($AppArgs -join ' ')
    & $nssm set $Name AppDirectory $Root
    & $nssm set $Name DisplayName $Display
    & $nssm set $Name Start SERVICE_AUTO_START
    & $nssm set $Name AppStdout (Join-Path $Root "logs\$Name.out.log")
    & $nssm set $Name AppStderr (Join-Path $Root "logs\$Name.err.log")
    & $nssm set $Name AppRotateFiles 1
    & $nssm set $Name AppExit Default Restart
    & $nssm set $Name AppRestartDelay 5000
    & $nssm start $Name | Out-Null
    Write-Host ("已安装并启动服务 {0}" -f $Name) -ForegroundColor Green
}

function Install-ScheduledTask {
    param([string]$Name, [string[]]$AppArgs, [string]$Display)
    $argument = ($AppArgs | ForEach-Object { if ($_ -match '\s') { '"{0}"' -f $_ } else { $_ } }) -join ' '
    $action = New-ScheduledTaskAction -Execute $pythonPath -Argument $argument -WorkingDirectory $Root
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType S4U -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description $Display -Force | Out-Null
    Start-ScheduledTask -TaskName $Name
    Write-Host ("已注册并启动计划任务 {0}" -f $Name) -ForegroundColor Green
}

switch ($Action) {
    'install' {
        $logs = Join-Path $Root 'logs'
        if (-not (Test-Path $logs)) { New-Item -ItemType Directory -Path $logs | Out-Null }
        if ($nssm) {
            Install-NssmService -Name $ServiceName -AppArgs $collectorArgs -Display '进程流量监控 · 采集端'
            Install-NssmService -Name $WebServiceName -AppArgs $webArgs -Display '进程流量监控 · Web 前端'
        } else {
            Install-ScheduledTask -Name $ServiceName -AppArgs $collectorArgs -Display '进程流量监控 · 采集端'
            Install-ScheduledTask -Name $WebServiceName -AppArgs $webArgs -Display '进程流量监控 · Web 前端'
        }
        Write-Host ("`n访问 http://127.0.0.1:{0}" -f $WebPort) -ForegroundColor Cyan
        Show-Status
    }
    'uninstall' {
        if ($nssm) {
            foreach ($name in @($ServiceName, $WebServiceName)) {
                & $nssm stop $name 2>$null | Out-Null
                & $nssm remove $name confirm 2>$null | Out-Null
                Write-Host ("已移除服务 {0}" -f $name) -ForegroundColor Yellow
            }
        }
        foreach ($name in @($ServiceName, $WebServiceName)) {
            $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($task) {
                Unregister-ScheduledTask -TaskName $name -Confirm:$false
                Write-Host ("已移除计划任务 {0}" -f $name) -ForegroundColor Yellow
            }
        }
        Show-Status
    }
}
