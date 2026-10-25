"""本地 IPC 客户端（前端进程侧）。

只做一件事：把命令发到采集端并取回数据。所有网络异常都转换成
``IpcError``，让 Flask 层能统一返回可读的错误提示，而不是 500 堆栈。

与原实现的区别：
* 用 ``common/protocol.py`` 的长度前缀帧，不再依赖"换行"边界；
* 每次请求独立连接 + 超时，采集端重启时前端能立刻感知并给出提示；
* 统一解包 ``errCode``，业务失败（如参数非法）会带出服务端的原始错误信息。
"""
from __future__ import annotations

import os
import socket
import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.config import bootstrap_sys_path, get_config
from common.protocol import (DEFAULT_MAX_BYTES, ProtocolError, make_request,
                             read_token, recv_message, send_message)

bootstrap_sys_path()


class IpcError(RuntimeError):
    """IPC 调用失败（连接失败 / 协议错误 / 业务错误）。"""

    def __init__(self, message: str, code: int = 500):
        super().__init__(message)
        self.code = code


class IpcClient:
    """采集端 IPC 客户端。"""

    def __init__(self, host: Optional[str] = None, port: Optional[int] = None,
                 timeout: Optional[float] = None, token: Optional[str] = None,
                 config=None):
        cfg = config or get_config()
        self.host = host or cfg.ipc.host
        self.port = int(port or cfg.ipc.port)
        self.timeout = float(timeout if timeout is not None else cfg.ipc.conn_timeout)
        self.max_bytes = int(cfg.ipc.max_message_bytes)
        self.token = token if token is not None else self._load_token(cfg)

    # ------------------------------------------------------------------ 令牌
    @staticmethod
    def _load_token(cfg) -> Optional[str]:
        env = os.environ.get("TM_IPC_TOKEN")
        if env:
            return env
        path = Path(cfg.ipc.token_file)
        if not path.is_absolute():
            path = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) / path
        return read_token(path)

    # ------------------------------------------------------------------ 请求
    def raw_request(self, cmd: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """发送命令并返回完整响应信封（含 errCode）。"""
        request = make_request(cmd, params or {}, self.token)
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                send_message(sock, request, self.max_bytes)
                response = recv_message(sock, self.max_bytes)
        except (ConnectionRefusedError, ConnectionResetError, socket.timeout, OSError) as exc:
            raise IpcError("无法连接采集服务 %s:%s（%s）。请先启动 collector/main.py"
                           % (self.host, self.port, exc), code=503) from exc
        except ProtocolError as exc:
            raise IpcError("IPC 协议错误: %s" % exc, code=502) from exc
        if response is None:
            raise IpcError("采集服务未返回数据", code=502)
        return response

    def request(self, cmd: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """发送命令并返回 ``data``；服务端报错时抛 ``IpcError``。"""
        response = self.raw_request(cmd, params)
        code = int(response.get("errCode") or 0)
        if code != 0:
            raise IpcError(response.get("errMsg") or ("IPC 错误码 %d" % code), code=code)
        return response.get("data")

    # ------------------------------------------------------------------ 便捷方法
    def ping(self) -> Dict[str, Any]:
        return self.request("ping")

    def realtime(self) -> Dict[str, Any]:
        return self.request("get_realtime")

    def dates(self):
        return (self.request("get_dates") or {}).get("dates", [])

    def history(self, date: str, proto: Optional[str] = None) -> Dict[str, Any]:
        return self.request("get_history", {"date": date, "proto": proto})

    def hourly(self, date: str) -> Dict[str, Any]:
        return self.request("get_hourly", {"date": date})

    def proc_detail(self, date: str, proc_name: str) -> Dict[str, Any]:
        return self.request("get_proc_detail", {"date": date, "proc_name": proc_name})

    def get_rules(self):
        return (self.request("get_rules") or {}).get("rules", [])

    def add_rule(self, proc_name: str, quota_mb: float, action: str = "alert") -> Dict[str, Any]:
        return self.request("add_rule", {"proc_name": proc_name, "quota_mb": quota_mb,
                                         "action": action})

    def remove_rule(self, proc_name: str) -> Dict[str, Any]:
        return self.request("remove_rule", {"proc_name": proc_name})

    def unblock(self, proc_name: str) -> Dict[str, Any]:
        return self.request("unblock", {"proc_name": proc_name})

    def alerts(self, limit: int = 200):
        return (self.request("get_alerts", {"limit": limit}) or {}).get("alerts", [])

    def export_csv(self, date: str) -> Dict[str, Any]:
        return self.request("export_data", {"date": date})

    def health(self) -> Dict[str, Any]:
        return self.request("get_health")

    def processes(self):
        return (self.request("get_processes") or {}).get("processes", [])


if __name__ == "__main__":
    client = IpcClient()
    try:
        print("ping:", client.ping())
        print("日期:", client.dates()[:5])
        info = client.realtime()
        print("实时进程数:", len(info.get("items", [])))
        print("健康:", client.health())
    except IpcError as exc:
        print("调用失败:", exc)
