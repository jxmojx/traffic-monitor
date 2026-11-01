"""IPC 服务端 + 客户端联调测试（真实 TCP，但不需要管理员/Npcap）。

这里覆盖的正是原版最容易在答辩现场翻车的地方：
* 半包：请求被拆成 3 段发送，服务端必须能重组；
* 粘包：两个请求挤在一次 sendall 里，服务端必须回两个响应；
* 大响应：导出 CSV 几百 KB，不能被 64KB 缓冲区截断；
* 令牌：错误的 token 必须被 401 拒绝，ping 作为探活命令免令牌；
* 兼容：旧版"一行一个 JSON"的客户端仍然能连上。
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import unittest
from datetime import datetime
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 采集端内部用"同目录直接 import"的写法（main.py 也是这么起的），
# 所以这里沿用 tests/ 下其他文件的约定：两个目录都放进 sys.path。
for _path in (ROOT, os.path.join(ROOT, "collector")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from collector.ipc_server import IpcServer
from collector.rules import RulesEngine
from collector.storage import RuleStore, Storage
from common.protocol import encode_message, make_request, recv_message
from tests.helpers import TempDir
from ui.ipc_client import IpcClient, IpcError

TOKEN = "unit-test-token-0123456789abcdef"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class FakeAggregator:
    """只实现 IPC 会调用的三个方法。"""

    def __init__(self):
        self.realtime_calls = 0

    def get_realtime(self, minutes=None):
        self.realtime_calls += 1
        return {
            "ts": "2026-09-24 10:00:00",
            "sample_seconds": 3.0,
            "items": [{"pid": 100, "name": "chrome.exe", "exe": r"C:\Apps\chrome.exe",
                       "proto": "TCP", "in_bytes": 1000, "out_bytes": 500,
                       "in_rate": 333.3, "out_rate": 166.6, "total_rate": 500.0}],
            "total_in_rate": 333.3, "total_out_rate": 166.6,
            "unattributed_bytes": 0, "attribution_rate": 100.0,
            "capture_state": "running", "queue_dropped": 0,
        }

    def known_processes(self):
        return [{"name": "chrome.exe", "exe": r"C:\Apps\chrome.exe"}]

    def health(self):
        return {"uptime_seconds": 12, "window_seconds": 60, "live_sample_seconds": 3.0,
                "stats": {}, "capture": {}, "mapper": {}, "rules": {}}


class IpcTestBase(unittest.TestCase):
    with_aggregator = True
    with_rules = True

    def setUp(self):
        self._tmp = TempDir()
        self.db_path = os.path.join(self._tmp.name, "traffic.db")
        self.storage = Storage(db_path=self.db_path)
        self.store = RuleStore(db_path=self.db_path)
        self.rules = None
        if self.with_rules:
            self.rules = RulesEngine(store=self.store, dry_run=True,
                                     runner=lambda script, timeout: (0, "2", ""),
                                     admin_check=lambda: True)
        self.agg = FakeAggregator() if self.with_aggregator else None
        self.port = free_port()
        self.config = SimpleNamespace(ipc=SimpleNamespace(
            host="127.0.0.1", port=self.port, max_message_bytes=8 << 20,
            require_token=True, max_workers=16, conn_timeout=5.0,
            token_file=os.path.join(self._tmp.name, "ipc.token")))
        self.server = IpcServer(storage=self.storage, rules=self.rules,
                                aggregator=self.agg, config=self.config, token=TOKEN)
        self.server.start()
        self._wait_ready()
        self.client = IpcClient(host="127.0.0.1", port=self.port,
                                timeout=5.0, token=TOKEN, config=self.config)

    def _wait_ready(self, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                IpcClient(host="127.0.0.1", port=self.port, timeout=0.5,
                          token=None, config=self.config).ping()
                return
            except IpcError:
                time.sleep(0.02)
        self.fail("IPC 服务在 %.1fs 内未就绪" % timeout)

    def tearDown(self):
        self.server.stop()
        self.store.close()
        self.storage.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------ 工具
    def seed(self, ts, rows):
        epoch = int(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").timestamp())
        self.storage.insert_window(ts, epoch, rows)

    @staticmethod
    def record(pid=100, name="chrome.exe", exe=r"C:\Apps\chrome.exe", proto="TCP",
               inb=1000, outb=500, inp=10, outp=5):
        return (pid, name, exe, proto, inb, outb, inp, outp)


class TestIpcCommands(IpcTestBase):

    def test_ping_without_token(self):
        """ping 是探活命令，不带令牌也应答（供启动自检）。"""
        anon = IpcClient(host="127.0.0.1", port=self.port, timeout=5.0,
                         token=None, config=self.config)
        data = anon.ping()
        self.assertTrue(data["pong"])
        self.assertIn("time", data)

    def test_ping_with_token(self):
        self.assertEqual(self.client.ping()["pong"], True)

    def test_bad_token_rejected(self):
        bad = IpcClient(host="127.0.0.1", port=self.port, timeout=5.0,
                        token="wrong", config=self.config)
        with self.assertRaises(IpcError) as ctx:
            bad.dates()
        self.assertEqual(ctx.exception.code, 401)

    def test_missing_token_rejected(self):
        anon = IpcClient(host="127.0.0.1", port=self.port, timeout=5.0,
                         token=None, config=self.config)
        with self.assertRaises(IpcError) as ctx:
            anon.dates()
        self.assertEqual(ctx.exception.code, 401)

    def test_unknown_command(self):
        resp = self.client.raw_request("no_such_command")
        self.assertEqual(resp["errCode"], 404)
        self.assertIn("未知命令", resp["errMsg"])

    def test_version_and_stats(self):
        version = self.client.request("get_version")
        self.assertEqual(version["protocol"], 2)
        self.assertIsInstance(version["pid"], int)
        stats = self.client.request("get_stats")
        self.assertIn("storage", stats)
        self.assertGreaterEqual(stats["ipc"]["requests"], 1)

    def test_health(self):
        health = self.client.health()
        self.assertIn("storage", health)
        self.assertIn("ipc", health)
        self.assertEqual(health["uptime_seconds"], 12)   # 来自 FakeAggregator

    def test_processes(self):
        self.assertEqual(self.client.processes()[0]["name"], "chrome.exe")

    def test_realtime(self):
        data = self.client.realtime()
        self.assertEqual(data["items"][0]["name"], "chrome.exe")
        self.assertEqual(self.agg.realtime_calls, 1)

    def test_missing_date_param(self):
        with self.assertRaises(IpcError) as ctx:
            self.client.history("")
        self.assertEqual(ctx.exception.code, 400)
        self.assertIn("date", str(ctx.exception))


class TestIpcHistory(IpcTestBase):

    def setUp(self):
        super().setUp()
        self.seed("2026-09-24 10:00:00", [
            self.record(100, "chrome.exe", r"C:\Apps\chrome.exe", "TCP", 1000, 500),
            self.record(200, "game.exe", r"C:\Games\game.exe", "UDP", 4000, 100),
        ])
        self.seed("2026-09-24 11:00:00", [
            self.record(100, "chrome.exe", r"C:\Apps\chrome.exe", "TCP", 500, 250),
        ])

    def test_dates(self):
        self.assertEqual(self.client.dates()[0], "2026-09-24")

    def test_history(self):
        data = self.client.history("2026-09-24")
        self.assertEqual(len(data["items"]), 2)
        self.assertEqual(data["items"][0]["proc_name"], "game.exe")
        self.assertEqual(data["total_in"], 5500)
        self.assertEqual(data["total_out"], 850)
        self.assertEqual({p["proto"] for p in data["protocols"]}, {"TCP", "UDP"})

    def test_history_proto_filter(self):
        data = self.client.history("2026-09-24", proto="UDP")
        self.assertEqual([i["proc_name"] for i in data["items"]], ["game.exe"])

    def test_hourly(self):
        hours = self.client.hourly("2026-09-24")["hours"]
        self.assertEqual(len(hours), 24)
        self.assertEqual(hours[10]["in_bytes"], 5000)
        self.assertEqual(hours[11]["in_bytes"], 500)

    def test_proc_detail(self):
        detail = self.client.proc_detail("2026-09-24", "chrome.exe")
        self.assertEqual(len(detail["hours"]), 24)
        self.assertEqual(detail["hours"][10]["in_bytes"], 1000)
        self.assertEqual(detail["protocols"]["TCP"]["out_bytes"], 750)
        self.assertEqual(detail["proc_name"], "chrome.exe")

    def test_export_small(self):
        data = self.client.export_csv("2026-09-24")
        self.assertEqual(data["rows"], 3)
        self.assertTrue(data["csv"].startswith("\ufeff时间"))
        self.assertTrue(data["filename"].endswith(".csv"))


class TestIpcLargePayload(IpcTestBase):
    """1400 行 × 约 60 字节 ≈ 84KB，超过原版 64KB 缓冲区的截断阈值。"""

    def test_export_1400_rows_not_truncated(self):
        rows = [self.record(pid=1000 + i, name="app%04d.exe" % i,
                            exe=r"C:\Apps\app%04d.exe" % i, proto="TCP",
                            inb=100000 + i, outb=200000 + i) for i in range(1400)]
        self.seed("2026-09-24 12:00:00", rows)
        data = self.client.export_csv("2026-09-24")
        self.assertEqual(data["rows"], 1400)
        self.assertGreater(len(data["csv"]), 80_000)
        self.assertIn("app1399.exe", data["csv"])
        # 最后一行数据必须完整（旧版 64KB 截断会丢掉尾部）
        self.assertIn(",101399,201399,10,5", data["csv"])


class TestIpcFraming(IpcTestBase):

    def _connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
        sock.settimeout(5.0)
        self.addCleanup(sock.close)
        return sock

    def test_fragmented_request(self):
        """把一帧拆成 3 段发，服务端必须等齐再解析。"""
        sock = self._connect()
        frame = encode_message(make_request("ping", {}, TOKEN))
        for chunk in (frame[:3], frame[3:9], frame[9:]):
            sock.sendall(chunk)
            time.sleep(0.02)
        response = recv_message(sock, 8 << 20)
        self.assertIsNotNone(response)
        self.assertTrue(response["data"]["pong"])

    def test_pipelined_requests(self):
        """两个请求挤在一次 sendall 里，必须收到两个完整响应。"""
        sock = self._connect()
        blob = (encode_message(make_request("ping", {}, TOKEN))
                + encode_message(make_request("get_dates", {}, TOKEN)))
        sock.sendall(blob)
        first = recv_message(sock, 8 << 20)
        second = recv_message(sock, 8 << 20)
        self.assertTrue(first["data"]["pong"])
        self.assertEqual(second["data"]["dates"], [])

    def test_legacy_line_protocol(self):
        """旧版"一行一个 JSON"的客户端仍然可用（向后兼容）。"""
        sock = self._connect()
        sock.sendall(json.dumps({"cmd": "get_dates", "token": TOKEN}).encode() + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            self.assertTrue(chunk, "服务端提前关闭了连接")
            buf += chunk
        payload = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        self.assertEqual(payload["errCode"], 0)
        self.assertEqual(payload["data"]["dates"], [])

    def test_garbage_rejected(self):
        """长度前缀声称 8MB+ 时必须拒绝，而不是把内存吃光。"""
        sock = self._connect()
        sock.sendall((((8 << 20) | 1).to_bytes(4, "big")))
        sock.settimeout(3.0)
        buf = b""
        try:
            while b"\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except OSError:
            pass
        self.assertIn(b"\n", buf, "超长帧应收到显式的 400 错误帧")
        payload = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        self.assertEqual(payload["errCode"], 400)
        self.assertIn("长度非法", payload["errMsg"])


class TestIpcConcurrency(IpcTestBase):

    def test_ten_clients_in_parallel(self):
        errors = []

        def worker(idx):
            try:
                client = IpcClient(host="127.0.0.1", port=self.port, timeout=5.0,
                                   token=TOKEN, config=self.config)
                for _ in range(5):
                    self.assertTrue(client.ping()["pong"])
                    client.dates()
            except Exception as exc:                    # noqa: BLE001
                errors.append("客户端%d: %s" % (idx, exc))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(self.server._stats["requests"], 50)


class TestIpcRules(IpcTestBase):

    def test_rule_lifecycle(self):
        created = self.client.add_rule("chrome.exe", 100, "alert")
        self.assertTrue(created["ok"])
        rules = self.client.get_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["proc_name"], "chrome.exe")
        self.assertEqual(rules[0]["quota_mb"], 100.0)

        self.client.add_rule("chrome.exe", 200, "block")
        rules = self.client.get_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["quota_mb"], 200.0)

        self.assertTrue(self.client.remove_rule("chrome.exe")["ok"])
        self.assertEqual(self.client.get_rules(), [])

    def test_invalid_action(self):
        with self.assertRaises(IpcError) as ctx:
            self.client.add_rule("chrome.exe", 100, "explode")
        self.assertEqual(ctx.exception.code, 400)

    def test_negative_quota(self):
        with self.assertRaises(IpcError) as ctx:
            self.client.add_rule("chrome.exe", -5, "alert")
        self.assertEqual(ctx.exception.code, 400)

    def test_unblock_unknown_process(self):
        """对未被阻断的进程解除阻断是幂等的（返回 ok，清理 0 条规则）。"""
        result = self.client.unblock("ghost.exe")
        self.assertTrue(result["ok"])
        self.assertEqual(result["removed_rules"], 0)

    def test_alerts_flow_through_ipc(self):
        self.client.add_rule("chrome.exe", 0.001, "alert")
        self.rules.check_window("2026-09-24 10:00:00",
                                [{"proc_name": "chrome.exe", "exe": "", "bytes": 5 << 20}])
        alerts = self.client.alerts()
        self.assertEqual(alerts[0]["proc_name"], "chrome.exe")
        self.assertIn("超过配额", alerts[0]["message"])

    def test_rule_survives_restart(self):
        """规则落库的关键证据：换一个引擎实例（模拟重启）后规则仍在。"""
        self.client.add_rule("steam.exe", 500, "block")
        store2 = RuleStore(db_path=self.db_path)
        self.addCleanup(store2.close)
        fresh = RulesEngine(store=store2, dry_run=True)
        self.assertEqual(fresh.get_rules()[0]["proc_name"], "steam.exe")
        self.assertEqual(fresh.get_rules()[0]["action"], "block")


class TestIpcWithoutAggregator(IpcTestBase):
    with_aggregator = False
    with_rules = False

    def test_realtime_returns_400(self):
        with self.assertRaises(IpcError) as ctx:
            self.client.realtime()
        self.assertEqual(ctx.exception.code, 400)
        self.assertIn("采集端未就绪", str(ctx.exception))

    def test_processes_empty_without_aggregator(self):
        self.assertEqual(self.client.processes(), [])

    def test_rules_empty_without_engine(self):
        self.assertEqual(self.client.get_rules(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
