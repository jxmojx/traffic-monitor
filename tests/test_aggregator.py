"""测试：聚合器（落库窗口 / 实时速率两条时间线 / 与规则引擎联动）。"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from datetime import datetime
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "collector"), os.path.join(ROOT, "ui")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from collector.aggregator import Aggregator
from collector.rules import RulesEngine
from collector.sniffer import PROTO_UDP, PacketSniffer
from collector.storage import RuleStore, Storage
from tests.helpers import FakeMapper, collector_config, fake_entry

MB = 1024 * 1024
TODAY = datetime.now().strftime("%Y-%m-%d")


class AggregatorTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "traffic.db")
        self.storage = Storage(db_path=self.db_path, retention_days=30)
        self.mapper = FakeMapper({
            50000: fake_entry(111, "chrome.exe", r"C:\Apps\chrome.exe"),
            50001: fake_entry(222, "qq.exe", r"C:\Apps\qq.exe"),
        })
        self.config = collector_config(window_seconds=1, live_sample_seconds=0.2)
        self.sniffer = PacketSniffer(self.mapper, config=self.config,
                                     packet_source=lambda item: None)
        self.agg = Aggregator(self.sniffer, self.mapper, self.storage,
                              window_seconds=1, config=self.config)

    def tearDown(self):
        self.agg.stop()
        self.sniffer.stop()
        self.storage.close()
        self._tmp.cleanup()

    # 工具
    def traffic(self, port, size, direction="in"):
        if direction == "in":
            self.sniffer.offer("8.8.8.8", "10.0.0.5", 443, port, size)
        else:
            self.sniffer.offer("10.0.0.5", "8.8.8.8", port, 443, size)
        self.sniffer.flush()


class TestWindowFlush(AggregatorTestBase):
    def test_flush_writes_one_window(self):
        self.traffic(50000, 1000, "in")
        self.traffic(50000, 400, "out")
        written = self.agg.flush_now()
        self.assertEqual(written, 1)
        rows = self.storage.query_by_date(TODAY)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["proc_name"], "chrome.exe")
        self.assertEqual(row["in_bytes"], 1000)
        self.assertEqual(row["out_bytes"], 400)
        self.assertEqual(row["exe"], r"C:\Apps\chrome.exe")
        self.assertEqual(row["proto"], "TCP")

    def test_flush_without_traffic_writes_nothing(self):
        self.assertEqual(self.agg.flush_now(), 0)
        self.assertEqual(self.storage.query_by_date(TODAY), [])

    def test_second_flush_is_empty(self):
        """增量语义：同一批流量不能被落两次库。"""
        self.traffic(50000, 1000)
        self.assertEqual(self.agg.flush_now(), 1)
        self.assertEqual(self.agg.flush_now(), 0)
        rows = self.storage.query_by_date(TODAY)
        self.assertEqual(sum(r["in_bytes"] for r in rows), 1000)

    def test_separate_protocols_and_processes(self):
        self.traffic(50000, 100, "in")
        self.traffic(50001, 200, "in")
        self.sniffer.offer("10.0.0.5", "8.8.8.8", 50001, 53, 50, PROTO_UDP)
        self.sniffer.flush()
        self.agg.flush_now()
        summary = {r["proc_name"]: r for r in self.storage.query_day_summary(TODAY)}
        self.assertEqual(summary["chrome.exe"]["in_bytes"], 100)
        self.assertEqual(summary["qq.exe"]["in_bytes"], 200)
        protos = {r["proto"] for r in self.storage.query_by_date(TODAY)}
        self.assertEqual(protos, {"TCP", "UDP"})

    def test_unattributed_bytes_recorded_in_stats(self):
        self.sniffer.offer("8.8.8.8", "10.0.0.5", 443, 60000, 999)   # 无归属
        self.sniffer.flush()
        self.agg.flush_now()
        health = self.agg.health()
        self.assertEqual(health["stats"]["unattributed_bytes_window"], 999)
        self.assertEqual(self.storage.query_by_date(TODAY), [])


class TestRulesIntegration(AggregatorTestBase):
    def test_window_triggers_quota_check(self):
        store = RuleStore(db_path=self.db_path)
        engine = RulesEngine(store=store, config=SimpleNamespace(rules=SimpleNamespace(
            alert_cooldown_seconds=300, netstat_timeout=5.0, simulate=False)),
            runner=lambda script, timeout=None: (0, "2", ""),
            admin_check=lambda: True)
        store.save_rule("chrome.exe", 0.001, "block", r"C:\Apps\chrome.exe")
        engine._load_rules()

        agg = Aggregator(self.sniffer, self.mapper, self.storage, rules=engine,
                         window_seconds=1, config=self.config)
        self.traffic(50000, 5000)
        agg.flush_now()

        self.assertTrue(engine.get_rules()[0]["blocked"])
        self.assertGreaterEqual(engine.health()["stats"]["blocks"], 1)
        store.close()

    def test_refresh_usage_from_db(self):
        # 先落一条当天记录
        self.storage.insert_window(
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"), int(time.time()),
            [(111, "chrome.exe", r"C:\Apps\chrome.exe", "TCP", 5 * MB, 0, 1, 0)])
        store = RuleStore(db_path=self.db_path)
        engine = RulesEngine(store=store, config=SimpleNamespace(rules=SimpleNamespace(
            alert_cooldown_seconds=300, netstat_timeout=5.0, simulate=False)),
            runner=lambda script, timeout=None: (0, "2", ""),
            admin_check=lambda: True)
        engine.add_rule("chrome.exe", 100, "alert")
        restored = self.agg.__class__(
            self.sniffer, self.mapper, self.storage, rules=engine,
            config=self.config).refresh_usage_from_db()
        self.assertEqual(restored, 1)
        self.assertEqual(engine.get_rules()[0]["used_mb"], 5.0)
        store.close()


class TestLiveRate(AggregatorTestBase):
    def test_rates_are_bytes_per_second(self):
        base = time.time()
        self.agg._sample_live(base)                 # 建立基线，此时没有历史增量
        self.traffic(50000, 2000, "in")
        self.traffic(50000, 1000, "out")
        self.agg._sample_live(base + 2.0)           # 2 秒后采样
        data = self.agg.get_realtime()
        self.assertEqual(len(data["items"]), 1)
        item = data["items"][0]
        self.assertEqual(item["name"], "chrome.exe")
        self.assertAlmostEqual(item["in_rate"], 1000.0, delta=1.0)
        self.assertAlmostEqual(item["out_rate"], 500.0, delta=1.0)
        self.assertAlmostEqual(item["total_rate"], 1500.0, delta=1.0)
        self.assertAlmostEqual(data["total_in_rate"], 1000.0, delta=1.0)

    def test_sorted_by_rate(self):
        base = time.time()
        self.agg._sample_live(base)
        self.traffic(50000, 100)      # chrome 慢
        self.traffic(50001, 900)      # qq 快
        self.agg._sample_live(base + 1.0)
        names = [i["name"] for i in self.agg.get_realtime()["items"]]
        self.assertEqual(names, ["qq.exe", "chrome.exe"])

    def test_counter_reset_does_not_produce_negative_rate(self):
        base = time.time()
        self.traffic(50000, 5000)
        self.agg._sample_live(base)
        # 模拟 PID 复用：计数器归零
        self.sniffer._totals.clear()
        self.agg._sample_live(base + 1.0)
        rates = [i["total_rate"] for i in self.agg.get_realtime()["items"]]
        self.assertTrue(all(r >= 0 for r in rates))

    def test_realtime_payload_shape(self):
        self.agg._sample_live(time.time())
        data = self.agg.get_realtime()
        for key in ("ts", "sample_seconds", "items", "total_in_rate",
                    "total_out_rate", "unattributed_bytes", "attribution_rate",
                    "capture_state", "queue_dropped"):
            self.assertIn(key, data)

    def test_reads_capture_stats_through(self):
        self.sniffer.offer("8.8.8.8", "10.0.0.5", 443, 60000, 800)
        self.sniffer.flush()
        data = self.agg.get_realtime()
        self.assertEqual(data["unattributed_bytes"], 800)
        self.assertEqual(data["attribution_rate"], 0.0)   # 百分数：全部未归属


class TestProcessCatalog(AggregatorTestBase):
    def test_known_processes_after_write(self):
        self.traffic(50000, 100)
        self.storage_flush = self.agg.flush_now()
        procs = {p["name"]: p for p in self.agg.known_processes()}
        self.assertIn("chrome.exe", procs)
        self.assertEqual(procs["chrome.exe"]["exe"], r"C:\Apps\chrome.exe")

    def test_health_shape(self):
        health = self.agg.health()
        for key in ("uptime_seconds", "window_seconds", "live_sample_seconds",
                    "stats", "storage", "capture", "mapper"):
            self.assertIn(key, health)
        self.assertEqual(health["window_seconds"], 1)
        self.assertIn("rows", health["storage"])


class TestThreadedRun(AggregatorTestBase):
    def test_background_thread_writes_windows(self):
        self.agg.start()
        self.traffic(50000, 12345)
        deadline = time.time() + 6
        total = 0
        while time.time() < deadline:
            total = sum(r["in_bytes"] for r in self.storage.query_by_date(TODAY))
            if total:
                break
            time.sleep(0.1)
        self.agg.stop()
        self.assertEqual(total, 12345)

    def test_start_recovers_usage(self):
        self.storage.insert_window(
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"), int(time.time()),
            [(111, "chrome.exe", r"C:\Apps\chrome.exe", "TCP", 7 * MB, 0, 1, 0)])
        store = RuleStore(db_path=self.db_path)
        engine = RulesEngine(store=store, config=SimpleNamespace(rules=SimpleNamespace(
            alert_cooldown_seconds=300, netstat_timeout=5.0, simulate=False)),
            runner=lambda script, timeout=None: (0, "2", ""),
            admin_check=lambda: True)
        engine.add_rule("chrome.exe", 100, "alert")
        agg = Aggregator(self.sniffer, self.mapper, self.storage, rules=engine,
                         window_seconds=1, config=self.config)
        agg.start()
        time.sleep(0.1)
        agg.stop()
        self.assertEqual(engine.get_rules()[0]["used_mb"], 7.0)
        store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
