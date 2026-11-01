"""前端展示包（Flask 进程，无需管理员）。

入口：
    python -m ui.app
    或安装后的 ``tm-ui`` 命令。

职责边界：只做 HTTP → IPC 的命令翻译，不抓包、不直接读写数据库。
"""

__all__ = ["app", "ipc_client", "openapi"]
