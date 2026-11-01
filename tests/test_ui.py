"""前端 Flask 层测试：把 HTTP 请求 → IPC 调用的翻译逻辑钉死。

这里**不启动采集端**，用 FakeClient 直接喂数据，验证三件事：
1. 每个接口都能把 IPC 返回的数据包装成 ``{"ok": true, "data": ...}``；
2. 参数校验失败返回 400 且带中文提示（而不是 500 堆栈）；
3. 采集端没启动时返回 503 且 ``collector_ok=false``，前端能据此显示"等待采集服务"。
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from ui.app import APP_VERSION, create_app  # noqa: E402
from ui.ipc_client import IpcError  # noqa: E402

REALTIME = {
    "ts": "2026-09-24 10:00:00", "sample_seconds": 3.0,
    "items": [{"pid": 100, "name": "chrome.exe", "exe": r"C:\Apps\chrome.exe",
               "proto": "TCP", "in_bytes": 3000, "out_bytes": 1000,
               "in_rate": 1000.0, "out_rate": 333.3, "total_rate": 1333.3}],
    "total_in_rate": 1000.0, "total_out_rate": 333.3,
    "unattributed_bytes": 0, "attribution_rate": 100.0,
    "capture_state": "running", "queue_dropped": 0,
}

HISTORY = {
    "date": "2026-09-24",
    "items": [{"proc_name": "chrome.exe", "exe": r"C:\Apps\chrome.exe",
               "proto": "TCP", "in_bytes": 3000, "out_bytes": 1000,
               "in_pkts": 30, "out_pkts": 10}],
    "protocols": [{"proto": "TCP", "in_bytes": 3000, "out_bytes": 1000}],
    "total_in": 3000, "total_out": 1000,
}


class FakeClient:
    """记录调用、返回固定数据；可按需抛 IpcError。"""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def _maybe_fail(self):
        if self.error is not None:
            raise self.error

    def realtime(self):
        self.calls.append(("realtime",))
        self._maybe_fail()
        return dict(REALTIME)

    def processes(self):
        self.calls.append(("processes",))
        return [{"name": "chrome.exe", "exe": r"C:\Apps\chrome.exe"}]

    def dates(self):
        self.calls.append(("dates",))
        self._maybe_fail()
        return ["2026-09-24"]

    def history(self, date, proto=None):
        self.calls.append(("history", date, proto))
        self._maybe_fail()
        data = dict(HISTORY)
        data["date"] = date
        return data

    def hourly(self, date):
        self.calls.append(("hourly", date))
        return {"date": date, "hours": [{"hour": "%02d" % h, "in_bytes": h,
                                         "out_bytes": 0, "in_pkts": 0, "out_pkts": 0}
                                        for h in range(24)]}

    def proc_detail(self, date, name):
        self.calls.append(("proc_detail", date, name))
        return {"date": date, "proc_name": name, "hours": [0] * 24,
                "protocols": {"TCP": {"in_bytes": 10, "out_bytes": 5}}}

    def get_rules(self):
        self.calls.append(("get_rules",))
        return [{"proc_name": "chrome.exe", "quota_mb": 100.0, "action": "alert",
                 "enabled": True, "used_mb": 12.5, "percent": 12.5, "blocked": False}]

    def add_rule(self, name, quota, action="alert"):
        self.calls.append(("add_rule", name, quota, action))
        self._maybe_fail()
        return {"ok": True, "rule": {"proc_name": name, "quota_mb": quota,
                                     "action": action}}

    def remove_rule(self, name):
        self.calls.append(("remove_rule", name))
        return {"ok": True}

    def unblock(self, name):
        self.calls.append(("unblock", name))
        return {"ok": True, "removed_rules": 2}

    def alerts(self, limit=200):
        self.calls.append(("alerts", limit))
        return [{"ts": "2026-09-24 10:00:00", "proc_name": "chrome.exe",
                 "message": "超过配额", "level": "warning", "action": "alert"}]

    def export_csv(self, date):
        self.calls.append(("export_csv", date))
        return {"date": date, "filename": "traffic_20260924.csv",
                "csv": "\ufeff时间,进程名\r\n2026-09-24 10:00:00,chrome.exe\r\n",
                "rows": 1}

    def health(self):
        self.calls.append(("health",))
        self._maybe_fail()
        return {"uptime_seconds": 30, "capture": {"state": "running"},
                "storage": {"rows": 10}, "ipc": {"requests": 3}}


def make_config(poll=3.0):
    return SimpleNamespace(
        ui=SimpleNamespace(poll_seconds=poll, host="127.0.0.1", port=5000),
        ipc=SimpleNamespace(host="127.0.0.1", port=9527, conn_timeout=5.0,
                            max_message_bytes=8 << 20, token_file="runtime/ipc.token"))


class UiTestBase(unittest.TestCase):
    client_error = None

    def setUp(self):
        self.fake = FakeClient(self.client_error)
        self.app = create_app(config=make_config(), client=self.fake)
        self.app.testing = True
        self.client = self.app.test_client()

    def get_json(self, url, status=200):
        response = self.client.get(url)
        self._check_status(response, status)
        return json.loads(response.data.decode("utf-8"))

    def post_json(self, url, payload, status=200):
        response = self.client.post(url, json=payload)
        self._check_status(response, status)
        return json.loads(response.data.decode("utf-8"))

    def _check_status(self, response, status):
        if response.status_code != status:
            self.fail("期望 HTTP %d，实际 %d：%s"
                      % (status, response.status_code,
                         response.data.decode("utf-8", "replace")[:400]))


class TestPages(UiTestBase):

    def test_index_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.data.decode("utf-8")
        self.assertIn("进程流量监控", html)
        # 配置改由 <body data-*> 传递（模板里不放内联 <script>，CSP 才能严格）
        self.assertIn('data-poll-seconds="3.0"', html)
        self.assertIn('src="/static/app.js"', html)

    def test_favicon(self):
        response = self.client.get("/favicon.ico")
        self.assertEqual(response.status_code, 200)
        self.assertIn("image/svg+xml", response.headers["Content-Type"])
        self.assertIn(b"<svg", response.data)

    def test_404_api_returns_json(self):
        data = self.get_json("/api/nope", status=404)
        self.assertFalse(data["ok"])
        self.assertIn("接口不存在", data["error"])

    def test_404_page_falls_back_to_index(self):
        response = self.client.get("/some/spa/path")
        self.assertEqual(response.status_code, 200)
        self.assertIn("进程流量监控", response.data.decode("utf-8"))


class TestRealtimeApi(UiTestBase):

    def test_realtime(self):
        data = self.get_json("/api/realtime")
        self.assertTrue(data["ok"])
        self.assertEqual(data["data"]["items"][0]["name"], "chrome.exe")
        self.assertEqual(data["data"]["items"][0]["total_rate"], 1333.3)

    def test_processes(self):
        data = self.get_json("/api/processes")
        self.assertEqual(data["data"][0]["name"], "chrome.exe")


class TestHistoryApi(UiTestBase):

    def test_dates(self):
        self.assertEqual(self.get_json("/api/dates")["data"], ["2026-09-24"])

    def test_history_default_date_and_hours(self):
        data = self.get_json("/api/history?date=2026-09-24")
        self.assertEqual(data["data"]["total_in"], 3000)
        self.assertEqual(len(data["data"]["hours"]), 24)
        self.assertIn(("hourly", "2026-09-24"), self.fake.calls)

    def test_history_proto_upper(self):
        self.get_json("/api/history?date=2026-09-24&proto=tcp")
        self.assertIn(("history", "2026-09-24", "TCP"), self.fake.calls)

    def test_history_bad_proto(self):
        data = self.get_json("/api/history?date=2026-09-24&proto=icmp", status=400)
        self.assertFalse(data["ok"])
        self.assertIn("TCP 或 UDP", data["error"])

    def test_hourly(self):
        data = self.get_json("/api/hourly?date=2026-09-24")
        self.assertEqual(len(data["data"]["hours"]), 24)

    def test_proc_detail(self):
        data = self.get_json("/api/proc?date=2026-09-24&proc_name=chrome.exe")
        self.assertEqual(data["data"]["proc_name"], "chrome.exe")

    def test_proc_detail_missing_name(self):
        data = self.get_json("/api/proc?date=2026-09-24", status=400)
        self.assertIn("proc_name", data["error"])


class TestRulesApi(UiTestBase):

    def test_list_rules(self):
        rules = self.get_json("/api/rules")["data"]
        self.assertEqual(rules[0]["used_mb"], 12.5)

    def test_add_rule(self):
        data = self.post_json("/api/rules", {"proc_name": "chrome.exe",
                                             "quota_mb": 100, "action": "block"})
        self.assertTrue(data["data"]["ok"])
        self.assertIn(("add_rule", "chrome.exe", 100.0, "block"), self.fake.calls)

    def test_add_rule_quota_string(self):
        data = self.post_json("/api/rules", {"proc_name": "a.exe", "quota_mb": "12.5"})
        self.assertTrue(data["data"]["ok"])
        self.assertIn(("add_rule", "a.exe", 12.5, "alert"), self.fake.calls)

    def test_add_rule_missing_name(self):
        self.assertIn("进程名", self.post_json("/api/rules", {"quota_mb": 10},
                                               status=400)["error"])

    def test_add_rule_bad_quota(self):
        data = self.post_json("/api/rules", {"proc_name": "a.exe", "quota_mb": "abc"},
                              status=400)
        self.assertIn("数字", data["error"])

    def test_add_rule_bad_action(self):
        data = self.post_json("/api/rules", {"proc_name": "a.exe", "quota_mb": 1,
                                             "action": "explode"}, status=400)
        self.assertIn("alert 或 block", data["error"])

    def test_add_rule_ipc_failure_is_400(self):
        self.fake.error = IpcError("配额必须大于 0", code=400)
        data = self.post_json("/api/rules", {"proc_name": "a.exe", "quota_mb": 1},
                              status=400)
        self.assertIn("配额必须大于 0", data["error"])

    def test_delete_rule(self):
        self.assertTrue(self.post_json("/api/rules/delete",
                                       {"proc_name": "chrome.exe"})["data"]["ok"])

    def test_unblock(self):
        data = self.post_json("/api/unblock", {"proc_name": "chrome.exe"})
        self.assertEqual(data["data"]["removed_rules"], 2)

    def test_alerts_limit_clamped(self):
        self.get_json("/api/alerts?limit=99999")
        self.assertIn(("alerts", 1000), self.fake.calls)


class TestExportApi(UiTestBase):

    def test_export_headers(self):
        response = self.client.get("/api/export?date=2026-09-24")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.headers["Content-Type"])
        self.assertIn("traffic_20260924.csv", response.headers["Content-Disposition"])
        body = response.data.decode("utf-8")
        self.assertTrue(body.startswith("\ufeff时间"))
        self.assertIn("chrome.exe", body)


class TestHealthApi(UiTestBase):

    def test_health_ok(self):
        data = self.get_json("/api/health")
        self.assertTrue(data["data"]["collector_ok"])
        self.assertEqual(data["data"]["ui"]["version"], APP_VERSION)

    def test_health_when_collector_down(self):
        self.fake.error = IpcError("无法连接采集服务", code=503)
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 503)
        payload = json.loads(response.data.decode("utf-8"))
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["data"]["collector_ok"])


class TestUiWhenCollectorDown(UiTestBase):
    client_error = IpcError("无法连接采集服务 127.0.0.1:9527", code=503)

    def test_realtime_503(self):
        data = self.get_json("/api/realtime", status=503)
        self.assertFalse(data["ok"])
        self.assertIn("无法连接采集服务", data["error"])

    def test_dates_503(self):
        self.get_json("/api/dates", status=503)


class TestUiWhenCollectorErrors(UiTestBase):
    client_error = IpcError("命令执行失败: 数据库被锁", code=500)

    def test_realtime_502(self):
        data = self.get_json("/api/realtime", status=502)
        self.assertIn("数据库被锁", data["error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
