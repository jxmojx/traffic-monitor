"""安全策略测试：写接口来源限制、令牌、限速、响应头、CSP 可落地性。

这里每条用例都对应一个真实会出事的场景：

* 监听 0.0.0.0 后，隔壁工位一句 ``curl -X POST`` 就把别人的网断了 → 回环限制；
* 浏览器里随便一个页面盲打本机 POST（CSRF），副作用已经发生 → 令牌 + CSP/nosniff；
* 脚本误连点反复调用 PowerShell 改防火墙 → 写接口限速；
* 页面有内联 ``<script>`` 时 CSP 形同虚设 → 模板里不许出现内联脚本。
"""
from __future__ import annotations

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common.config import Config
from tests.helpers import TempDir
from ui.app import create_app
from ui.security import RateLimiter, install_security, is_loopback, token_ok


class RecordingClient:
    """任何方法都返回 {}，用于让写接口走到"业务成功"分支。"""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def _call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return {}
        return _call


def make_app(**ui_overrides):
    cfg = Config()
    for key, value in ui_overrides.items():
        setattr(cfg.ui, key, value)
    client = RecordingClient()
    app = create_app(cfg, client=client)
    app.config["TESTING"] = True
    return app, client


class ResponseHeaderTest(unittest.TestCase):
    def setUp(self):
        self.app, _ = make_app()

    def test_page_has_security_headers(self):
        response = self.app.test_client().get("/")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_api_responses_are_not_cached(self):
        response = self.app.test_client().get("/api/health")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_csp_forbids_inline_scripts(self):
        csp = self.app.test_client().get("/").headers["Content-Security-Policy"]
        script_src = [part for part in csp.split(";") if "script-src" in part][0]
        self.assertNotIn("unsafe-inline", script_src)
        self.assertNotIn("unsafe-eval", script_src)

    def test_headers_can_be_disabled(self):
        app, _ = make_app(security_headers=False)
        response = app.test_client().get("/")
        self.assertNotIn("Content-Security-Policy", response.headers)


class TemplatesHaveNoInlineScriptTest(unittest.TestCase):
    def test_templates_have_no_inline_script(self):
        templates = os.path.join(ROOT, "ui", "templates")
        pattern = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.IGNORECASE)
        offenders = []
        for name in sorted(os.listdir(templates)):
            if not name.endswith(".html"):
                continue
            with open(os.path.join(templates, name), encoding="utf-8") as handle:
                text = handle.read()
            if pattern.search(text):
                offenders.append(name)
        self.assertEqual(offenders, [], "这些模板还有内联 <script>，CSP 会拦住它们")

    def test_config_passed_via_data_attribute(self):
        app, _ = make_app()
        app.config["TM_CONFIG"].ui.poll_seconds = 7.0
        html = app.test_client().get("/").get_data(as_text=True)
        self.assertIn('data-poll-seconds="7.0"', html)
        self.assertNotIn("window.__TM__", html)


class RemoteWriteTest(unittest.TestCase):
    PAYLOAD = {"proc_name": "chrome.exe"}

    def _post(self, app, remote="10.1.2.3"):
        return app.test_client().post("/api/rules/delete", json=self.PAYLOAD,
                                      environ_overrides={"REMOTE_ADDR": remote})

    def test_remote_write_is_rejected_by_default(self):
        app, client = make_app()
        response = self._post(app)
        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.get_json()["ok"])
        self.assertIn("只允许本机", response.get_json()["error"])
        self.assertEqual(client.calls, [], "被拦下的请求不能触达采集端")

    def test_local_write_passes(self):
        app, client = make_app()
        response = self._post(app, remote="127.0.0.1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(client.calls[0][0], "remove_rule")

    def test_remote_write_allowed_when_configured(self):
        app, client = make_app(allow_remote_writes=True)
        response = self._post(app)
        self.assertEqual(response.status_code, 200,
                         "显式开启后应放行（此时日志里会留 warning）")

    def test_remote_read_is_not_restricted(self):
        app, _ = make_app()
        response = app.test_client().get("/api/health",
                                         environ_overrides={"REMOTE_ADDR": "10.1.2.3"})
        self.assertIn(response.status_code, (200, 503))


class TokenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.token_file = os.path.join(self.tmp.name, "ui.token")
        self.app, self.client = make_app(require_token=True, token_file=self.token_file)
        self.http = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def _read_token(self):
        with open(self.token_file, encoding="utf-8") as handle:
            return handle.read().strip()

    def test_token_file_is_generated(self):
        self.assertTrue(os.path.exists(self.token_file))
        self.assertGreaterEqual(len(self._read_token()), 16)

    def test_write_without_token_is_401(self):
        response = self.http.post("/api/rules/delete", json={"proc_name": "x"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.client.calls, [])

    def test_write_with_wrong_token_is_401(self):
        response = self.http.post("/api/rules/delete", json={"proc_name": "x"},
                                  headers={"X-TM-Token": "wrong"})
        self.assertEqual(response.status_code, 401)

    def test_write_with_correct_token_passes(self):
        response = self.http.post("/api/rules/delete", json={"proc_name": "x"},
                                  headers={"X-TM-Token": self._read_token()})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.calls[0][0], "remove_rule")

    def test_read_does_not_need_token(self):
        self.assertIn(self.http.get("/api/health").status_code, (200, 503))

    def test_token_compare_is_constant_time_helper(self):
        self.assertTrue(token_ok("abc", "abc"))
        self.assertFalse(token_ok("abc", "abd"))
        self.assertFalse(token_ok(None, "abc"))
        self.assertFalse(token_ok("abc", ""))


class RateLimitTest(unittest.TestCase):
    def test_write_burst_returns_429(self):
        app, client = make_app(write_rate_per_minute=2)
        http = app.test_client()
        codes = [http.post("/api/rules/delete", json={"proc_name": "x"}).status_code
                 for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])
        self.assertEqual(len(client.calls), 2, "被限速的请求不应触达采集端")

    def test_limit_is_per_path(self):
        app, _ = make_app(write_rate_per_minute=1)
        http = app.test_client()
        first = http.post("/api/rules/delete", json={"proc_name": "x"})
        second = http.post("/api/unblock", json={"proc_name": "x"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200, "不同接口各自计数")

    def test_reads_are_not_limited(self):
        app, _ = make_app(write_rate_per_minute=1)
        http = app.test_client()
        for _ in range(5):
            self.assertIn(http.get("/api/health").status_code, (200, 503))

    def test_limiter_window_slides(self):
        limiter = RateLimiter(limit=2, window_seconds=10.0)
        self.assertTrue(limiter.allow("k", now=100.0))
        self.assertTrue(limiter.allow("k", now=101.0))
        self.assertFalse(limiter.allow("k", now=102.0))
        self.assertTrue(limiter.allow("k", now=111.0), "窗口滑过之后应恢复")

    def test_limiter_reset(self):
        limiter = RateLimiter(limit=1, window_seconds=60.0)
        self.assertTrue(limiter.allow("k"))
        self.assertFalse(limiter.allow("k"))
        limiter.reset()
        self.assertTrue(limiter.allow("k"))


class LoopbackTest(unittest.TestCase):
    def test_loopback_addresses(self):
        for address in ("127.0.0.1", "127.5.6.7", "::1", "::ffff:127.0.0.1", None, ""):
            with self.subTest(address=address):
                self.assertTrue(is_loopback(address))

    def test_non_loopback_addresses(self):
        for address in ("10.0.0.1", "192.168.1.20", "8.8.8.8", "fe80::1", "not-an-ip"):
            with self.subTest(address=address):
                self.assertFalse(is_loopback(address))


class InstallReturnsLimiterTest(unittest.TestCase):
    def test_limiter_is_exposed_for_ops(self):
        app, _ = make_app(write_rate_per_minute=5)
        limiter = app.extensions.get("tm_limiter")
        self.assertIsInstance(limiter, RateLimiter)
        self.assertEqual(limiter.limit, 5)

    def test_install_is_idempotent_for_given_limiter(self):
        app, _ = make_app()
        cfg = app.config["TM_CONFIG"]
        limiter = install_security(app, cfg)
        self.assertIsInstance(limiter, RateLimiter)


if __name__ == "__main__":
    unittest.main()
