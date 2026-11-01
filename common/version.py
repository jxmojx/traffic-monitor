"""版本单一事实源。

打包（``pyproject.toml`` 用 ``dynamic = ["version"]``）、
页面页脚、``/api/health``、``tm-doctor`` 全部从这里取版本号，
避免"改了代码忘了改版本"的三处漂移。

版本语义（SemVer）：
* MAJOR：IPC 协议或数据库 schema 不兼容变更（当前协议 v2 / schema v2）；
* MINOR：新增接口、新增部署形态（本轮 v3 是 MINOR）；
* PATCH：缺陷修复、性能优化、文档修正。
"""
from __future__ import annotations

__version__ = "3.0.0"

#: IPC 协议版本（与 ``common/protocol.py`` 保持一致，由测试守护）
PROTOCOL_VERSION = 2
#: SQLite schema 版本（与 ``collector/storage.py`` 保持一致，由测试守护）
SCHEMA_VERSION = 2

VERSION_INFO = {
    "name": "traffic-monitor",
    "version": __version__,
    "protocol": PROTOCOL_VERSION,
    "schema": SCHEMA_VERSION,
}


def version_string() -> str:
    """给日志/启动横幅用的一行版本串。"""
    return "%s (protocol v%d, schema v%d)" % (
        __version__, PROTOCOL_VERSION, SCHEMA_VERSION)
