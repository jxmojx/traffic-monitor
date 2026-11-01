"""可观测性测试：``/metrics`` 端点、IPC 指标命令、JSON 日志格式。

覆盖的失败模式都是"上线后才知道"的那一类：

* ``/metrics`` 在采集端掉线时**仍要 200**，只翻 ``tm_collector_up 0``
  （抓取失败会让告警链路整体抖动，指标本身要能表达故障）；
* 抓取自身不能污染 QPS 统计（否则监控曲线被 scrape 周期带偏）；
* 采集端进程的指标要能经 IPC 汇总到同一个抓取端点；
* ``json_logs = true`` 时日志必须是单行 JSON，容器里 ``jq`` 能直接解析。
"""
from __future__ import annotations

import json
import logging
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "collector")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common import metrics
from common.logging_setup import JsonFormatter, build_formatter, reset_logging, setup_logging
from tests.helpers import TempDir
from tests.test_ipc import IpcTestBase
from ui.app import create_app
from ui.ipc_client import IpcError

COLLECTOR_TEXT = (
    "# HELP tm_sniffer_packets_total 抓到的报文数\n"
    "# TYPE tm_sniffer_packets_total counter\n"
    "tm_sniffer_packets_total 42\n"
)


class StubClient:
    """只实现 ``/metrics`` 与错误路径需要的调用。"""

    def __init__(self, payload=None, error=None):
        self.payload = payload
        self.error = error
        self.calls = []

    def request(self, cmd, params=None):
        self.calls.append((cmd, params))
        if self.error is not None:
            raise self.error
        return self.payload

    def realtime(self):
        self.calls.append(("realtime",))
        if self.error is not None:
            raise self.error
        return {"items": []}


def _make_app(client):
    from common.config import Config
    cfg = Config()
    cfg.ui.poll_seconds = 3.0
    return create_app(cfg, client=client)


def _metric_value(text, name):
    for line in text.splitlines():
        if line.startswith(name + " "):
            return float(line.split(" ")[-1])
    return None


class MetricsEndpointTest(unittest.TestCase):
    def setUp(self):
        metrics.REGISTRY.reset()

    def test_content_type_and_body(self):
        app = _make_app(StubClient({"text": COLLECTOR_TEXT}))
        client = app.test_client()
        response = client.get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/plain", response.headers["Content-Type"])
        body = response.get_data(as_text=True)
        self.assertIn("tm_collector_up 1", body)
        self.assertIn("tm_sniffer_packets_total 42", body, "采集端指标应被合并进来")
        self.assertIn("# TYPE tm_build_info gauge", body)

    def test_collector_down_still_returns_200(self):
        app = _make_app(StubClient(error=IpcError("连接失败", code=503)))
        response = app.test_client().get("/metrics")
        self.assertEqual(response.status_code, 200, "采集端掉线不能让抓取失败")
        body = response.get_data(as_text=True)
        self.assertIn("tm_collector_up 0", body)

    def test_scrape_is_not_counted_in_request_metrics(self):
        app = _make_app(StubClient({"text": COLLECTOR_TEXT}))
        client = app.test_client()
        client.get("/")
        client.get("/metrics")
        client.get("/metrics")
        body = client.get("/metrics").get_data(as_text=True)
        total = _metric_value(body, 'tm_http_requests_total{method="GET",status="200"}')
        self.assertEqual(total, 1.0, "只有 / 被计数，三次 /metrics 不应计入")

    def test_error_response_increments_error_counter(self):
        app = _make_app(StubClient(error=IpcError("参数错误", code=400)))
        client = app.test_client()
        client.get("/api/realtime")            # errorhandler 转 502
        body = client.get("/metrics").get_data(as_text=True)
        self.assertIn('tm_ipc_errors_total{code="400"} 1', body)
        self.assertIsNotNone(
            _metric_value(body, 'tm_http_errors_total{method="GET"}'))

    def test_collector_metrics_appended_even_without_trailing_newline(self):
        app = _make_app(StubClient({"text": "tm_x_total 1"}))
        body = app.test_client().get("/metrics").get_data(as_text=True)
        self.assertIn("tm_x_total 1\n", body)

    def test_empty_collector_payload_is_ignored(self):
        app = _make_app(StubClient({}))
        response = app.test_client().get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertIn("tm_collector_up 1", response.get_data(as_text=True))


class CollectorMetricsCommandTest(IpcTestBase):
    def test_get_metrics_returns_prometheus_text(self):
        metrics.REGISTRY.reset()
        metrics.REGISTRY.counter("tm_ipc_test_total", "测试计数").inc(7)
        data = self.client.request("get_metrics")
        self.assertIn("text", data)
        self.assertIn("tm_ipc_test_total 7", data["text"])
        self.assertIn("# TYPE tm_ipc_test_total counter", data["text"])

    def test_metrics_command_is_counted(self):
        metrics.REGISTRY.reset()
        self.client.request("get_metrics")
        text = self.client.request("get_metrics")["text"]
        self.assertIn('tm_ipc_requests_total{cmd="get_metrics",result="ok"}', text)


class JsonLoggingTest(unittest.TestCase):
    def setUp(self):
        # tests/__init__.py 为了压噪音全局 disable 了日志，这里要单独打开
        logging.disable(logging.NOTSET)
        reset_logging()
        self.tmp = TempDir()

    def tearDown(self):
        reset_logging()
        self.tmp.cleanup()
        logging.disable(logging.CRITICAL)

    def test_formatter_emits_single_line_json(self):
        formatter = JsonFormatter()
        record = logging.LogRecord("collector.rules", logging.WARNING, "x.py", 12,
                                   "进程 %s 超配额", ("chrome.exe",), None)
        line = formatter.format(record)
        self.assertNotIn("\n", line)
        payload = json.loads(line)
        self.assertEqual(payload["level"], "WARNING")
        self.assertEqual(payload["logger"], "collector.rules")
        self.assertEqual(payload["message"], "进程 chrome.exe 超配额")
        self.assertTrue(payload["ts"].endswith("Z"))
        self.assertIn("thread", payload)

    def test_exception_is_embedded(self):
        formatter = JsonFormatter()
        try:
            raise RuntimeError("炸了")
        except RuntimeError:
            record = logging.LogRecord("x", logging.ERROR, "x.py", 1, "失败", (), sys.exc_info())
        payload = json.loads(formatter.format(record))
        self.assertIn("RuntimeError", payload["exception"])

    def test_extra_fields_are_projected(self):
        formatter = JsonFormatter()
        record = logging.LogRecord("x", logging.INFO, "x.py", 1, "hi", (), None)
        record.cmd = "get_rules"
        payload = json.loads(formatter.format(record))
        self.assertEqual(payload["cmd"], "get_rules")

    def test_build_formatter_switches_on_flag(self):
        self.assertIsInstance(build_formatter(True), JsonFormatter)
        self.assertIsInstance(build_formatter(False), logging.Formatter)
        self.assertNotIsInstance(build_formatter(False), JsonFormatter)

    def test_setup_logging_writes_json_lines(self):
        from types import SimpleNamespace
        cfg = SimpleNamespace(logging=SimpleNamespace(
            level="INFO", dir=self.tmp.name, max_bytes=1 << 20,
            backup_count=1, console=False, json_logs=True))
        logger = setup_logging(cfg, filename="json.log")
        logger.info("结构化日志 %d", 1)
        for handler in logging.getLogger().handlers:
            handler.flush()
        path = os.path.join(self.tmp.name, "json.log")
        with open(path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line.strip()]
        self.assertTrue(lines)
        payload = json.loads(lines[-1])
        self.assertEqual(payload["message"], "结构化日志 1")


if __name__ == "__main__":
    unittest.main()
