"""进程流量监控助手 · 公共层

被 collector/ 与 ui/ 两个独立进程共同依赖，因此放在项目根目录。
安装后 ``common`` 与 ``collector``、``ui`` 一起作为顶层包发布。
"""

from common.version import (  # noqa: F401  (对外约定：common.__version__)
    PROTOCOL_VERSION,
    SCHEMA_VERSION,
    VERSION_INFO,
    __version__,
    version_string,
)

__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
    "SCHEMA_VERSION",
    "VERSION_INFO",
    "version_string",
]
