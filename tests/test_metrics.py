"""指标注册表测试（纯标准库，无外部依赖）。"""
import os
import sys
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common.metrics import BUCKETS, REGISTRY, Gauge, Histogram, Registry, render_all, timer  # noqa: F401


def _parse(text):
    """把 exposition 文本解析成 {序列名: 值}，用于断言。"""
    out = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.rpartition(" ")
        out[name] = float(value)
    return out


class CounterTest(unittest.TestCase):
    def setUp(self):
        self.reg = Registry()

    def test_inc_and_value(self):
        c = self.reg.counter("tm_test_total", "测试计数")
        c.inc()
        c.inc(2.5)
        self.assertEqual(c.value(), 3.5)
        self.assertEqual(_parse(self.reg.render())["tm_test_total"], 3.5)

    def test_same_name_and_labels_return_same_series(self):
        a = self.reg.counter("tm_x_total", "h", method="GET")
        b = self.reg.counter("tm_x_total", "h", method="GET")
        a.inc(5)
        self.assertIs(a, b)
        self.assertEqual(b.value(), 5)

    def test_different_labels_are_different_series(self):
        self.reg.counter("tm_x_total", "h", method="GET").inc(1)
        self.reg.counter("tm_x_total", "h", method="POST").inc(3)
        text = self.reg.render()
        self.assertIn('tm_x_total{method="GET"} 1', text)
        self.assertIn('tm_x_total{method="POST"} 3', text)
        self.assertEqual(text.count("# HELP tm_x_total"), 1, "HELP 不能重复输出")
        self.assertEqual(text.count("# TYPE tm_x_total"), 1, "TYPE 不能重复输出")


class GaugeTest(unittest.TestCase):
    def test_set_inc_dec(self):
        g = Gauge("tm_g", "h", ())
        g.set(10)
        g.dec(3)
        g.inc(1)
        self.assertEqual(g.value(), 8)
        self.assertIn("tm_g 8", g.render()[0])


class HistogramTest(unittest.TestCase):
    def test_buckets_are_cumulative(self):
        h = Histogram("tm_h", "h", (), buckets=(0.1, 1.0))
        for value in (0.05, 0.5, 2.0):
            h.observe(value)
        lines = h.render()
        self.assertIn('tm_h_bucket{le="0.1"} 1', lines)
        self.assertIn('tm_h_bucket{le="1"} 2', lines)
        self.assertIn('tm_h_bucket{le="+Inf"} 3', lines)
        self.assertEqual(h.count(), 3)
        self.assertAlmostEqual(h.total(), 2.55, places=6)

    def test_labels_and_buckets_together(self):
        h = Histogram("tm_h", "h", (("route", "/api"),), buckets=(0.1,))
        h.observe(0.01)
        self.assertIn('tm_h_bucket{route="/api",le="0.1"} 1', h.render()[0])

    def test_registry_histogram_default_buckets(self):
        h = Histogram("tm_d", "h", ())
        self.assertEqual(h.buckets, tuple(sorted(BUCKETS)))


class RenderTest(unittest.TestCase):
    def test_help_and_type_sorted_once(self):
        reg = Registry()
        reg.counter("tm_b_total", "b 的说明")
        reg.gauge("tm_a", "a 的说明")
        text = reg.render()
        self.assertLess(text.index("# HELP tm_a"), text.index("# HELP tm_b_total"))
        self.assertIn("# TYPE tm_a gauge", text)
        self.assertIn("# TYPE tm_b_total counter", text)
        self.assertTrue(text.endswith("\n"))

    def test_help_newlines_are_flattened(self):
        reg = Registry()
        reg.counter("tm_c_total", "第一行\n第二行")
        self.assertIn("# HELP tm_c_total 第一行 第二行", reg.render())

    def test_render_all_concatenates(self):
        a, b = Registry(), Registry()
        a.counter("tm_q_total", "q").inc(1)
        b.counter("tm_r_total", "r").inc(2)
        text = render_all(a, b)
        self.assertIn("tm_q_total 1", text)
        self.assertIn("tm_r_total 2", text)

    def test_render_empty_registry(self):
        self.assertEqual(render_all(Registry()), "# no metrics yet\n")

    def test_reset_clears(self):
        reg = Registry()
        reg.counter("tm_z_total", "z").inc(1)
        reg.reset()
        self.assertEqual(reg.names(), [])
        self.assertEqual(_parse(reg.render()), {})


class TimerTest(unittest.TestCase):
    def test_timer_observes_elapsed(self):
        reg = Registry()
        h = reg.histogram("tm_lat_seconds", "h")
        with timer(h):
            time.sleep(0.01)
        self.assertEqual(h.count(), 1)
        self.assertGreaterEqual(h.total(), 0.009)

    def test_timer_with_none_is_noop(self):
        with timer(None):
            pass

    def test_timer_observes_even_on_exception(self):
        reg = Registry()
        h = reg.histogram("tm_err_seconds", "h")
        with self.assertRaises(ValueError), timer(h):
            raise ValueError("boom")
        self.assertEqual(h.count(), 1)


class ConcurrencyTest(unittest.TestCase):
    def test_parallel_increments_are_safe(self):
        reg = Registry()
        c = reg.counter("tm_conc_total", "并发")

        def worker():
            for _ in range(1000):
                c.inc()

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(c.value(), 8000)


class GlobalRegistryTest(unittest.TestCase):
    def test_module_level_registry_is_reusable(self):
        REGISTRY.reset()
        REGISTRY.counter("tm_probe_total", "探针").inc(2)
        self.assertIn("tm_probe_total 2", REGISTRY.render())
        REGISTRY.reset()


if __name__ == "__main__":
    unittest.main()
