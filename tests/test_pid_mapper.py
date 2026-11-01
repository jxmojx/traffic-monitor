"""测试：端口 → 进程映射（粘滞缓存 / LRU / 生命周期）。"""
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

from collector.pid_mapper import PidMapper

SELF_PID = os.getpid()
LIVE_PID = os.getpid()


class FakeSource:
    """可编程的"端口表"来源，模拟 get_connections() 的一次快照。"""

    def __init__(self, pairs=None):
        self.pairs = list(pairs or [])
        self.calls = 0
        self.error = None

    def __call__(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return list(self.pairs)


def make_mapper(source, sticky_ttl=120.0, name_cache_max=2048, refresh_interval=60.0):
    config = SimpleNamespace(collector=SimpleNamespace(
        map_refresh_seconds=refresh_interval,
        port_sticky_ttl=sticky_ttl,
        name_cache_max=name_cache_max,
    ))
    return PidMapper(source=source, config=config)


class TestRefresh(unittest.TestCase):
    def test_refresh_builds_map(self):
        source = FakeSource([(50000, LIVE_PID), (50001, LIVE_PID)])
        mapper = make_mapper(source)
        mapper.refresh()
        entry = mapper.lookup(50000)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.pid, LIVE_PID)
        self.assertTrue(entry.name)
        self.assertEqual(mapper.lookup(50001).pid, LIVE_PID)

    def test_missing_port_returns_none(self):
        mapper = make_mapper(FakeSource([(50000, LIVE_PID)]))
        mapper.refresh()
        self.assertIsNone(mapper.lookup(41000))
        self.assertIsNone(mapper.lookup_pid(41000))

    def test_invalid_rows_skipped(self):
        source = FakeSource([(0, LIVE_PID), (50002, 0), (50003, LIVE_PID)])
        mapper = make_mapper(source)
        mapper.refresh()
        self.assertEqual(sorted(mapper.port_map), [50003])


class TestStickyCache(unittest.TestCase):
    def test_port_survives_one_empty_snapshot(self):
        """短连接的真实场景：这一秒连接还在，下一秒 get_connections 里就没有了。"""
        source = FakeSource([(50000, LIVE_PID)])
        mapper = make_mapper(source, sticky_ttl=60.0)
        mapper.refresh()
        source.pairs = []            # 连接已关闭
        mapper.refresh()
        # 未过期 → 仍然保留，避免"流量归属闪断"
        self.assertIsNotNone(mapper.lookup(50000))

    def test_port_expires_after_ttl(self):
        source = FakeSource([(50000, LIVE_PID)])
        mapper = make_mapper(source, sticky_ttl=10.0)
        mapper.refresh()
        entry = mapper.port_map[50000]
        mapper.port_map[50000] = entry._replace(ts=entry.ts - 100)   # 人为让它过期
        source.pairs = []
        mapper.refresh()
        self.assertIsNone(mapper.lookup(50000))

    def test_fresh_snapshot_overrides_sticky(self):
        source = FakeSource([(50000, LIVE_PID)])
        mapper = make_mapper(source, sticky_ttl=60.0)
        mapper.refresh()
        source.pairs = [(50000, LIVE_PID)]
        mapper.refresh()
        entry = mapper.port_map[50000]
        mapper.port_map[50000] = entry._replace(ts=entry.ts - 100)   # 旧条目本该过期
        source.pairs = []
        mapper.refresh()
        self.assertIsNone(mapper.lookup(50000))
        self.assertEqual(mapper.stats()["refreshes"], 3)


class TestLookupStats(unittest.TestCase):
    def test_hit_rate(self):
        mapper = make_mapper(FakeSource([(50000, LIVE_PID)]))
        mapper.refresh()
        mapper.lookup(50000)
        mapper.lookup(50000)
        mapper.lookup(41000)
        stats = mapper.stats()
        self.assertEqual(stats["lookups"], 3)
        self.assertEqual(stats["hits"], 2)
        self.assertEqual(stats["misses"], 1)
        self.assertAlmostEqual(stats["hit_rate"], 0.6667, places=4)


class TestNameCache(unittest.TestCase):
    def test_name_lookup_falls_back_for_dead_pid(self):
        mapper = make_mapper(FakeSource([]))
        name = mapper.name_of(999999)
        self.assertEqual(name, "unknown(999999)")   # 不抛异常
        self.assertEqual(mapper.name_of(999999), name)   # 命中缓存

    def test_cache_is_bounded(self):
        mapper = make_mapper(FakeSource([]), name_cache_max=8)
        for pid in range(200000, 200100):          # 不存在的 pid，逐个塞进缓存
            mapper.name_of(pid)
        self.assertLessEqual(len(mapper._name_cache), 8)

    def test_get_proc_name_alias_kept(self):
        """旧代码里到处在用 _get_proc_name，别名必须仍可用。"""
        mapper = make_mapper(FakeSource([]))
        self.assertEqual(mapper._get_proc_name(SELF_PID), mapper.name_of(SELF_PID))


class TestLocalIps(unittest.TestCase):
    def test_always_contains_loopback(self):
        mapper = make_mapper(FakeSource([]))
        self.assertIn("127.0.0.1", mapper.local_ips)
        self.assertIn("127.0.0.1", mapper.refresh_local_ips())
        self.assertIsInstance(mapper.local_ips, frozenset)


class TestLifecycle(unittest.TestCase):
    def test_stop_is_prompt(self):
        mapper = make_mapper(FakeSource([(50000, LIVE_PID)]), refresh_interval=5.0)
        mapper.start()
        self.assertTrue(mapper.port_map)          # start() 立即刷新一次
        started = time.time()
        mapper.stop()
        mapper._thread.join(timeout=2.0)
        self.assertFalse(mapper._thread.is_alive(), "停止信号必须能立刻打断等待")
        self.assertLess(time.time() - started, 2.0)

    def test_refresh_loop_survives_errors(self):
        source = FakeSource([(50000, LIVE_PID)])
        mapper = make_mapper(source, refresh_interval=0.01)
        source.error = RuntimeError("psutil 抖了一下")
        mapper.start()
        time.sleep(0.1)
        mapper.stop()
        self.assertGreater(source.calls, 1, "单轮刷新失败不应终止后台线程")
        self.assertGreaterEqual(mapper.stats()["errors"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
