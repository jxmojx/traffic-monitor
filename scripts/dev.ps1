<#
.SYNOPSIS
    进程流量监控助手 —— Windows 下的开发任务入口（Makefile 的等价物）。

.DESCRIPTION
    这个项目的主战场是 Windows（Npcap + 防火墙），但 `make` 默认不在 Windows 上。
    与其在文档里写一串容易记错的 python -m ... 命令，不如给一个短入口：

        pwsh scripts/dev.ps1 test
        pwsh scripts/dev.ps1 doctor
        pwsh scripts/dev.ps1 demo

.PARAMETER Task
    install | install-dev | test | lint | fmt | wheel | doctor | demo | ui | smoke | ui-smoke | clean
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'install-dev', 'test', 'lint', 'fmt', 'wheel',
                 'doctor', 'demo', 'ui', 'smoke', 'ui-smoke', 'clean', 'help')]
    [string]$Task = 'help',

    [int]$Port = 9527,
    [int]$WebPort = 5000
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root
$env:PYTHONIOENCODING = 'utf-8'

$Py = if ($env:PYTHON) { $env:PYTHON } else { 'python' }

function Invoke-Step {
    param([string]$Label, [scriptblock]$Block)
    Write-Host "==> $Label" -ForegroundColor Cyan
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "$Label 失败（exit $LASTEXITCODE）" }
}

switch ($Task) {
    'help' {
        Write-Host '用法: pwsh scripts/dev.ps1 <task>' -ForegroundColor Green
        Write-Host '  install      安装运行依赖'
        Write-Host '  install-dev  安装开发依赖（ruff/wheel/scapy）'
        Write-Host '  test         全量单元测试'
        Write-Host '  lint         代码风格检查'
        Write-Host '  fmt          自动修复可修的风格问题'
        Write-Host '  wheel        构建 wheel 到 dist/'
        Write-Host '  doctor       部署自检'
        Write-Host '  demo         演示模式起采集端（无需管理员/Npcap）'
        Write-Host '  ui           起前端'
        Write-Host '  smoke        采集端 IPC 冒烟'
        Write-Host '  ui-smoke     全链路冒烟（采集端 + 前端）'
        Write-Host '  clean        清理缓存与构建产物'
    }
    'install'     { Invoke-Step '可编辑安装' { & $Py -m pip install -e . } }
    'install-dev' { Invoke-Step '可编辑安装（含开发依赖）' { & $Py -m pip install -e '.[dev,capture]' } }
    'test'        { Invoke-Step '单元测试' { & $Py -m unittest discover -s tests -t . -v } }
    'lint'        { Invoke-Step 'ruff check' { & $Py -m ruff check . } }
    'fmt'         { Invoke-Step 'ruff --fix' { & $Py -m ruff check . --fix } }
    'wheel'       { Invoke-Step '构建 wheel' { & $Py -m pip wheel . -w dist --no-deps } }
    'doctor'      { Invoke-Step '部署自检' { & $Py -m common.doctor } }
    'demo'        { Invoke-Step '演示模式采集端' { & $Py -m collector.main --demo --port $Port } }
    'ui'          { Invoke-Step '前端' { & $Py -m ui.app --port $WebPort --ipc-port $Port } }
    'smoke'       { Invoke-Step '采集端 IPC 冒烟' { & $Py scripts/smoke_test.py } }
    'ui-smoke'    { Invoke-Step '全链路冒烟' { & $Py scripts/ui_smoke.py } }
    'clean' {
        Invoke-Step '清理' {
            foreach ($path in @('build', 'dist', '.ruff_cache', '.pytest_cache')) {
                if (Test-Path $path) { Remove-Item -Recurse -Force $path }
            }
            Get-ChildItem -Recurse -Directory -Filter '__pycache__' |
                ForEach-Object { Remove-Item -Recurse -Force $_.FullName }
            Get-ChildItem -Directory -Filter '*.egg-info' |
                ForEach-Object { Remove-Item -Recurse -Force $_.FullName }
        }
    }
}
