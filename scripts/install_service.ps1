<#
.SYNOPSIS
    【兼容入口】注册/卸载/查看「进程流量监控」的开机自启项。

.DESCRIPTION
    v3 起真正的实现在 deploy\windows\install-service.ps1：
      * 有 NSSM 时注册为 Windows 服务（崩溃自动重启）；
      * 没有 NSSM 时退回计划任务（-RunLevel Highest -AtStartup）。

    本文件保留旧路径与旧参数名，只做参数转译后转调上面的脚本，
    以免仓库里出现两份各自演进的注册逻辑（v2 时这里单独实现过一版计划任务，
    v3 加了服务模式后两边开始分叉——重复实现比"多一层转发"更贵）。

    新代码请直接调用 deploy\windows\install-service.ps1。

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

# 项目根目录 = 本脚本上一级
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'deploy\windows\install-service.ps1'

if (-not (Test-Path $target)) {
    throw "未找到 $target。请确认仓库完整（deploy\windows\ 目录缺失），或在项目根执行：git checkout -- deploy"
}

Write-Host "==> 转发到 $target -Action $Action" -ForegroundColor DarkGray

$forward = @{ Action = $Action; Root = $root }
if ($PythonExe) { $forward['Python'] = $PythonExe }

& $target @forward
exit $LASTEXITCODE
