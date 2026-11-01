"""本地 IPC 服务（采集端）。

采集进程与 Web 展示进程必须完全分离，两者之间只通过本地 Socket 通信。

改造点：

1. **消息边界不可靠**：原实现是"一行一个 JSON"，服务端
   ``conn.recv(65536)`` 读一次就 ``json.loads``。TCP 是字节流，没有消息边界——
   请求被拆成两个包时直接解析失败；两个请求挤在一个包里时第二个被丢掉；
   响应超过 64KB（比如导出十几万行 CSV）时被截断，前端拿到半个 JSON。
   → 现在改为 **4 字节大端长度前缀 + JSON 负载**，收发都用 ``recv_exact``
   循环读满，单条消息上限可配（默认 8MB）。
2. **旧版客户端立刻不可用**：协议一换，老前端全废。
   → 服务端根据首字节自动识别：``{`` 开头按旧的行协议处理，否则按长度前缀处理，
   响应也按请求的协议返回。升级过程可以只重启一端。
3. **任何人连上就能断网**：9527 是本地端口，任何本地进程都能发 ``add_rule``。
   → 增加共享令牌认证（``runtime/ipc.token``，仅当前用户可读，
   也可用环境变量 ``TM_IPC_TOKEN`` 覆盖），客户端必须携带 ``token``。
4. **单连接串行**：原实现一个线程循环 accept 后又串行处理，前端一次卡顿会拖住后面。
   → 改成 ``ThreadingTCPServer``，每个连接一个工作线程，并限制最大并发。
"""
from __future__ import annotations

import json
import os
import socketserver
import sys
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, Optional

try:
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import get_config

from common import metrics
from common.logging_setup import get_logger
from common.protocol import (
    PROTOCOL_VERSION,
    ProtocolError,
    TokenError,
    make_error,
    make_ok,
    read_token,
    token_ok,
)


class _Handler(socketserver.StreamRequestHandler):
    """单连接处理：兼容长度前缀帧与旧版行协议。"""

    def handle(self) -> None:                       # noqa: C901 - 协议分支
        server: "IpcServer" = self.server.engine          # type: ignore[attr-defined]
        peer = "%s:%s" % self.client_address[:2]
        try:
            while True:
                message, legacy = self._read_request()
                if message is None:
                    return                            # 对端正常关闭
                response = server.dispatch(message)
                self._write_response(response, legacy)
        except (ConnectionResetError, BrokenPipeError):
            return
        except ProtocolError as exc:
            try:
                self._write_response(make_error(400, str(exc)), True)
            except OSError:
                pass
        except Exception as exc:                      # 单连接出错不能影响服务
            server.log.exception("处理请求失败 (%s): %s", peer, exc)
            try:
                self._write_response(make_error(500, "服务端内部错误"), True)
            except OSError:
                pass

    # ------------------------------------------------------------------ 读取
    def _read_request(self):
        first = self.rfile.read(1)
        if not first:
            return None, False
        if first == b"{":                             # 旧版："{...}\\n"
            rest = b""
            while not rest.endswith(b"\n"):
                chunk = self.rfile.read(1)
                if not chunk:
                    break
                rest += chunk
            raw = first + rest
            return json.loads(raw.decode("utf-8", "replace")), True

        header = first + self.rfile.read(3)
        if len(header) < 4:
            return None, False
        length = int.from_bytes(header, "big")
        server: "IpcServer" = self.server.engine          # type: ignore[attr-defined]
        if length <= 0 or length > server.max_message_bytes:
            raise ProtocolError("消息长度非法: %d" % length)
        body = self.rfile.read(length)
        if len(body) < length:
            return None, False
        return json.loads(body.decode("utf-8", "replace")), False

    # ------------------------------------------------------------------ 写出
    def _write_response(self, response: Dict[str, Any], legacy: bool) -> None:
        payload = json.dumps(response, ensure_ascii=False).encode("utf-8")
        if legacy:
            self.wfile.write(payload + b"\n")
        else:
            self.wfile.write(len(payload).to_bytes(4, "big") + payload)
        self.wfile.flush()

    # ------------------------------------------------------------------ 收尾
    def finish(self) -> None:
        """连接结束时关掉"本线程"的数据库连接。

        ThreadingTCPServer 是"一条连接一个线程"，每个线程第一次查库都会
        新建一个线程本地连接。前端每 3 秒轮询一次，一天下来线程数上千；
        不在这里显式关闭，就只能等 GC 回收（Windows 上表现为句柄越攒越多、
        退出时删库失败）。
        """
        server = getattr(self.server, "engine", None)
        if server is not None:
            targets = [getattr(server, "storage", None),
                       getattr(getattr(server, "rules", None), "store", None)]
            for obj in targets:
                if obj is None:
                    continue
                try:
                    obj.close()
                except Exception:                     # 关闭失败不影响连接收尾
                    pass
        super().finish()


class _ThreadingServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class IpcServer:
    """IPC 服务端：把采集端能力暴露给前端进程。"""

    def __init__(self, collector=None, storage=None, aggregator=None, rules=None,
                 host: Optional[str] = None, port: Optional[int] = None,
                 config=None, token: Optional[str] = None, demo: bool = False):
        cfg = config or get_config()
        self.collector = collector
        self.storage = storage
        self.aggregator = aggregator
        self.rules = rules
        self.demo = bool(demo)
        self.host = host or cfg.ipc.host
        self.port = int(port or cfg.ipc.port)
        self.max_message_bytes = int(cfg.ipc.max_message_bytes)
        self.require_token = bool(cfg.ipc.require_token)
        self.token_file = cfg.ipc.token_file
        self.log = get_logger("ipc")
        self._pool = threading.BoundedSemaphore(int(cfg.ipc.max_workers))
        self._server: Optional[_ThreadingServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started_at = time.time()
        self._stats = {"requests": 0, "errors": 0, "legacy_requests": 0}

        self.token = token if token is not None else (
            self._load_token() if self.require_token else None)
        self.commands: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "ping": self._cmd_ping,
            "get_realtime": self._cmd_realtime,
            "get_dates": self._cmd_dates,
            "get_history": self._cmd_history,
            "get_hourly": self._cmd_hourly,
            "get_proc_detail": self._cmd_proc_detail,
            "get_rules": self._cmd_rules,
            "add_rule": self._cmd_add_rule,
            "remove_rule": self._cmd_remove_rule,
            "unblock": self._cmd_unblock,
            "get_alerts": self._cmd_alerts,
            "export_data": self._cmd_export,
            "get_version": self._cmd_version,
            "get_stats": self._cmd_stats,
            "get_health": self._cmd_health,
            "get_processes": self._cmd_processes,
            "get_metrics": self._cmd_metrics,
        }

    # ------------------------------------------------------------------ 令牌
    def _load_token(self) -> str:
        """读取（必要时生成）共享令牌。

        路径必须来自 ``ipc.token_file``。早期版本这里写死
        ``<项目根>/runtime/ipc.token``：一旦用户用配置文件或
        ``TM_IPC__TOKEN_FILE`` 指定了别的位置，服务端仍去项目目录读写，
        而前端按配置去新位置读——两边拿到不同令牌（甚至一边为空），
        表现为前端每个请求都返回"IPC 令牌校验失败"。
        """
        env = os.environ.get("TM_IPC_TOKEN")
        if env:
            return env
        token = read_token(self.token_file)
        if token:
            return token
        from common.protocol import ensure_token
        return ensure_token(self.token_file)

    def _check_token(self, message: Dict[str, Any]) -> None:
        token = message.get("token")
        if self.token and not token_ok(token, self.token):
            raise TokenError("IPC 令牌校验失败")

    # ------------------------------------------------------------------ 路由
    def dispatch(self, message: Dict[str, Any]) -> Dict[str, Any]:
        self._stats["requests"] += 1
        if not isinstance(message, dict):
            self._stats["errors"] += 1
            return make_error(400, "请求必须是 JSON 对象")
        cmd = str(message.get("cmd") or "")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            self._stats["errors"] += 1
            return make_error(400, "params 必须是 JSON 对象")
        if cmd == "ping":                       # 探活不要求令牌，供启动自检使用
            return make_ok(self._cmd_ping({}))
        try:
            self._check_token(message)
        except TokenError as exc:
            self._stats["errors"] += 1
            return make_error(401, str(exc))

        handler = self.commands.get(cmd)
        if handler is None:
            self._stats["errors"] += 1
            return make_error(404, "未知命令: %s" % cmd)
        if not self._pool.acquire(blocking=True, timeout=10):
            self._stats["errors"] += 1
            metrics.REGISTRY.counter("tm_ipc_requests_total", "IPC 命令数",
                                     cmd=cmd, result="busy").inc()
            return make_error(503, "服务端繁忙，请稍后重试")
        try:
            result = handler(params)
            metrics.REGISTRY.counter("tm_ipc_requests_total", "IPC 命令数",
                                     cmd=cmd, result="ok").inc()
            return make_ok(result)
        except ValueError as exc:
            self._stats["errors"] += 1
            metrics.REGISTRY.counter("tm_ipc_requests_total", "IPC 命令数",
                                     cmd=cmd, result="error").inc()
            return make_error(400, "参数错误: %s" % exc)
        except ProtocolError as exc:
            self._stats["errors"] += 1
            metrics.REGISTRY.counter("tm_ipc_requests_total", "IPC 命令数",
                                     cmd=cmd, result="error").inc()
            return make_error(400, str(exc))
        except Exception as exc:
            self._stats["errors"] += 1
            metrics.REGISTRY.counter("tm_ipc_requests_total", "IPC 命令数",
                                     cmd=cmd, result="error").inc()
            self.log.exception("命令 %s 执行失败", cmd)
            return make_error(500, "命令执行失败: %s" % exc)
        finally:
            self._pool.release()

    # ------------------------------------------------------------------ 命令
    def _cmd_ping(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {"pong": True, "version": PROTOCOL_VERSION,
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

    def _cmd_version(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "python": sys.version.split()[0],
            "pid": os.getpid(),
            "started_at": datetime.fromtimestamp(self._started_at)
                                   .strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _cmd_realtime(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        if self.aggregator is None:
            raise ValueError("采集端未就绪")
        return self.aggregator.get_realtime()

    def _cmd_dates(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {"dates": self.storage.all_dates() if self.storage else []}

    def _cmd_history(self, params: Dict[str, Any]) -> Dict[str, Any]:
        date = str(params.get("date") or "").strip()
        if not date:
            raise ValueError("缺少 date 参数")
        proto = params.get("proto") or None
        items = self.storage.query_day_summary(date, proto)
        protocols = self.storage.query_proto_summary(date)
        return {
            "date": date,
            "items": items,
            "protocols": protocols,
            "total_in": sum(int(i["in_bytes"] or 0) for i in items),
            "total_out": sum(int(i["out_bytes"] or 0) for i in items),
        }

    def _cmd_hourly(self, params: Dict[str, Any]) -> Dict[str, Any]:
        date = str(params.get("date") or "").strip()
        if not date:
            raise ValueError("缺少 date 参数")
        return {"date": date, "hours": self.storage.query_hourly_trend(date)}

    def _cmd_proc_detail(self, params: Dict[str, Any]) -> Dict[str, Any]:
        date = str(params.get("date") or "").strip()
        name = str(params.get("proc_name") or "").strip()
        if not date or not name:
            raise ValueError("缺少 date 或 proc_name 参数")
        detail = self.storage.query_proc_hourly(date, name)
        detail["date"] = date
        detail["proc_name"] = name
        return detail

    def _cmd_rules(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {"rules": self.rules.get_rules() if self.rules else []}

    def _cmd_add_rule(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if self.rules is None:
            raise ValueError("规则引擎未就绪")
        result = self.rules.add_rule(params.get("proc_name"), params.get("quota_mb"),
                                     params.get("action") or "alert")
        if not result.get("ok"):
            raise ValueError(result.get("err") or "添加规则失败")
        return result

    def _cmd_remove_rule(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if self.rules is None:
            raise ValueError("规则引擎未就绪")
        return self.rules.remove_rule(params.get("proc_name"))

    def _cmd_unblock(self, params: Dict[str, Any]) -> Dict[str, Any]:
        if self.rules is None:
            raise ValueError("规则引擎未就绪")
        result = self.rules.unblock(params.get("proc_name"))
        if not result.get("ok"):
            raise ValueError(result.get("err") or "解除失败")
        return result

    def _cmd_alerts(self, params: Dict[str, Any]) -> Dict[str, Any]:
        limit = int(params.get("limit") or 200)
        return {"alerts": self.rules.get_alerts(limit) if self.rules else []}

    def _cmd_export(self, params: Dict[str, Any]) -> Dict[str, Any]:
        date = str(params.get("date") or "").strip()
        if not date:
            raise ValueError("缺少 date 参数")
        csv_text = self.storage.export_csv(date)
        # csv 模块每行以 "\r\n" 结尾，行数 = 换行数 - 1（表头）
        return {"date": date, "filename": "traffic_%s.csv" % date.replace("-", ""),
                "csv": csv_text, "rows": max(csv_text.count("\n") - 1, 0)}

    def _cmd_stats(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        return {"storage": self.storage.db_stats() if self.storage else None,
                "ipc": dict(self._stats),
                "demo": bool(self.demo),
                "uptime_seconds": int(time.time() - self._started_at)}

    def _cmd_health(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "ipc": dict(self._stats),
            "demo": bool(self.demo),
            "uptime_seconds": int(time.time() - self._started_at),
            "storage": self.storage.db_stats() if self.storage else None,
        }
        if self.aggregator is not None:
            payload.update(self.aggregator.health())
            payload.pop("storage", None)
            payload["storage"] = self.storage.db_stats() if self.storage else None
        return payload

    def _cmd_processes(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        if self.aggregator is None:
            return {"processes": []}
        return {"processes": self.aggregator.known_processes()}

    def _cmd_metrics(self, _params: Dict[str, Any]) -> Dict[str, Any]:
        """返回本进程全部指标的 Prometheus 文本（供前端 ``/metrics`` 合并）。"""
        return {"text": metrics.REGISTRY.render()}

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        server = _ThreadingServer((self.host, self.port), _Handler)
        server.engine = self                     # 传给 handler
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever,
                                        name="ipc-server", daemon=True)
        self._thread.start()
        self.log.info("IPC 服务已启动 %s:%s（协议 v%d，令牌校验=%s）",
                      self.host, self.port, PROTOCOL_VERSION,
                      "开启" if self.token else "关闭")

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        self.log.info("IPC 服务已停止")

    def serve_forever(self) -> None:
        self.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    @property
    def address(self):
        return (self.host, self.port)


if __name__ == "__main__":
    from collector.aggregator import Aggregator
    from collector.pid_mapper import PidMapper
    from collector.sniffer import PacketSniffer
    from collector.storage import Storage

    mapper = PidMapper()
    mapper.start()
    sniffer = PacketSniffer(mapper)
    sniffer.start()
    st = Storage()
    agg = Aggregator(sniffer, mapper, st)
    agg.start()
    server = IpcServer(storage=st, aggregator=agg)
    print("IPC 测试服务启动于 %s:%s" % (server.host, server.port))
    print("令牌文件: runtime/ipc.token")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()
        agg.stop()
        sniffer.stop()
        mapper.stop()
