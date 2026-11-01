"""采集端包（后台进程）。

入口：
    python -m collector.main [--demo|--check|--no-capture]
    或安装后的 ``tm-collector`` 命令。

本包只在 Windows 上提供完整能力（Npcap 抓包 + PowerShell 防火墙），
在 Linux/macOS 上抓包可跑、断网规则退化为"只告警"（见 ``collector.rules``）。
"""

__all__ = ["main"]
