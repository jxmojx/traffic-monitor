"""测试：抓包归属与聚合（不依赖 Npcap / 管理员权限）。

PacketSniffer 支持注入"包源"和直接 offer() 报文，
因此可以在普通用户、没有 Npcap 的环境里验证方向判断、端口反查、
批量提交、增量语义与统计口径。
"""
from __future__ import annotations

import os
import sys
import time
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "collector"), os.path.join(ROOT, "ui")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sniffer import PROTO_TCP, PROTO_UDP, PacketSniffer

from tests.helpers import FakeMapper, collector_config, fake_entry


class Entry(SimpleNamespace):
    """PidMapper.lookup 返回值的替身。"""


def _entry(pid, name, exe=""):
    return Entry(pid=pid, name=name, exe=exe or ("C:\\Apps\\" + name))


def make_config(**kwargs):
    return collector_config(**kwargs)


class SnifferTestBase(unittest.TestCase):
    def setUp(self):
        self.mapper = FakeMapper({
            50000: _entry(111, "chrome.exe"),
            50001: _entry(222, "qq.exe"),
        })
        self.sniffer = PacketSniffer(self.mapper, config=make_config())

    def tearDown(self):
        self.sniffer.stop()
        self.sniffer.flush()

    def feed(self, src, sport, dst, dport, size, proto=PROTO_TCP):
        """投递并立即并入累计器（等价于聚合线程的一次 flush）。"""
        self.assertTrue(self.sniffer.offer(src, dst, sport, dport, size, proto))
        self.sniffer.flush()

class TestDirection(SnifferTestBase):
    def test_inbound_counts_as_in(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 1500)
        delta, un = self.sniffer.take_delta()
        bucket = delta[(111, "TCP")]
        self.assertEqual(bucket["in_bytes"], 1500)
        self.assertEqual(bucket["in_pkts"], 1)
        self.assertEqual(bucket["out_bytes"], 0)
        self.assertEqual(un["bytes"], 0)

    def test_outbound_counts_as_out(self):
        self.feed("10.0.0.5", 50000, "8.8.8.8", 443, 800)
        delta, _ = self.sniffer.take_delta()
        bucket = delta[(111, "TCP")]
        self.assertEqual(bucket["out_bytes"], 800)
        self.assertEqual(bucket["out_pkts"], 1)
        self.assertEqual(bucket["in_bytes"], 0)

    def test_udp_is_tracked_separately(self):
        self.feed("10.0.0.5", 50001, "8.8.8.8", 53, 60, proto=PROTO_UDP)
        delta, _ = self.sniffer.take_delta()
        self.assertIn((222, "UDP"), delta)
        self.assertNotIn((222, "TCP"), delta)
        self.assertEqual(delta[(222, "UDP")]["out_bytes"], 60)

    def test_foreign_traffic_ignored(self):
        """两边都不是本机地址（混杂模式旁路报文）应直接丢弃且不计入任何统计。"""
        self.sniffer.offer("1.1.1.1", "2.2.2.2", 1234, 50000, 999)
        self.sniffer.flush()
        delta, un = self.sniffer.take_delta()
        self.assertEqual(delta, {})
        self.assertEqual(un["bytes"], 0)
        self.assertEqual(self.sniffer.stats()["attributed_packets"], 0)


class TestAttribution(SnifferTestBase):
    def test_unknown_port_is_unattributed(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 60000, 4096)
        delta, un = self.sniffer.take_delta()
        self.assertEqual(delta, {})
        self.assertEqual(un["bytes"], 4096)
        self.assertEqual(un["pkts"], 1)
        stats = self.sniffer.stats()
        self.assertEqual(stats["unattributed_bytes"], 4096)
        self.assertEqual(stats["attribution_rate"], 0.0)      # 百分数：0%

    def test_attribution_rate_mixed(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 3000)     # 归到 chrome
        self.feed("8.8.8.8", 443, "10.0.0.5", 60000, 1000)     # 未归属
        stats = self.sniffer.stats()
        self.assertEqual(stats["attributed_bytes"], 3000)
        self.assertEqual(stats["unattributed_bytes"], 1000)
        self.assertAlmostEqual(stats["attribution_rate"], 75.0, places=2)

    def test_well_known_ports_recorded(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 443, 512)        # 本机 443 无映射
        self.feed("8.8.8.8", 443, "10.0.0.5", 123, 128)
        top = {item["port"]: item["bytes"]
               for item in self.sniffer.stats()["top_unattributed_ports"]}
        self.assertEqual(top.get(443), 512)
        self.assertEqual(top.get(123), 128)

    def test_packet_counters(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 100)
        self.feed("8.8.8.8", 443, "10.0.0.5", 60000, 100)
        stats = self.sniffer.stats()
        self.assertEqual(stats["packets"], 2)
        self.assertEqual(stats["attributed_packets"], 1)


class TestDeltaSemantics(SnifferTestBase):
    def test_take_delta_is_incremental(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 1000)
        first, _ = self.sniffer.take_delta()
        self.assertEqual(first[(111, "TCP")]["in_bytes"], 1000)

        second, _ = self.sniffer.take_delta()
        self.assertEqual(second, {}, "第二次取增量必须是空的，否则会重复落库")

        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 500)
        third, _ = self.sniffer.take_delta()
        self.assertEqual(third[(111, "TCP")]["in_bytes"], 500)

    def test_unattributed_delta_is_incremental(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 60000, 300)
        _, un1 = self.sniffer.take_delta()
        self.assertEqual(un1["bytes"], 300)
        self.feed("8.8.8.8", 443, "10.0.0.5", 60000, 200)
        _, un2 = self.sniffer.take_delta()
        self.assertEqual(un2["bytes"], 200)

    def test_peek_totals_does_not_clear(self):
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 700)
        self.sniffer.flush()
        first = self.sniffer.peek_totals()
        second = self.sniffer.peek_totals()
        self.assertEqual(first[(111, "TCP")]["in_bytes"], 700)
        self.assertEqual(second[(111, "TCP")]["in_bytes"], 700)


class TestQueue(SnifferTestBase):
    def test_queue_full_is_counted_not_raised(self):
        self.sniffer = PacketSniffer(self.mapper, config=make_config(queue_size=2))
        self.assertTrue(self.sniffer.offer("8.8.8.8", "10.0.0.5", 1, 50000, 10))
        self.assertTrue(self.sniffer.offer("8.8.8.8", "10.0.0.5", 1, 50000, 10))
        self.assertFalse(self.sniffer.offer("8.8.8.8", "10.0.0.5", 1, 50000, 10))
        self.assertEqual(self.sniffer.stats()["queue_dropped"], 1)


class TestLifecycle(SnifferTestBase):
    def test_start_stop_with_injected_source(self):
        """注入包源时不应要求管理员/Npcap。"""
        self.sniffer = PacketSniffer(self.mapper, config=make_config(),
                                     packet_source=lambda item: None)
        self.assertTrue(self.sniffer.start())
        self.assertEqual(self.sniffer.stats()["state"], "running")
        self.feed("8.8.8.8", 443, "10.0.0.5", 50000, 1234)
        deadline = time.time() + 3
        found = {}
        while time.time() < deadline:
            found, _ = self.sniffer.take_delta()
            if found:
                break
            time.sleep(0.02)
        self.assertEqual(found[(111, "TCP")]["in_bytes"], 1234)
        self.sniffer.stop()
        self.assertEqual(self.sniffer.stats()["state"], "stopped")

    def test_refreshes_local_ips_periodically(self):
        self.sniffer = PacketSniffer(
            self.mapper,
            config=make_config(batch_flush_ms=20, local_ip_refresh_seconds=0.01),
            packet_source=lambda item: None)
        self.sniffer.start()
        time.sleep(0.3)
        self.sniffer.stop()
        self.assertGreater(self.mapper.refresh_calls, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
