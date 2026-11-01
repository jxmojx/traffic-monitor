"""部署工件测试：Dockerfile / compose / systemd / Windows 服务脚本 / 存活探针。

这些文件平时不进单元测试视野，但它们坏掉的代价最高——镜像构建失败、
服务起不来、探针误判导致容器被反复重启。这里用"文本契约 + 真实行为"两种手段兜住：

* 文本契约：关键指令必须在（``USER`` 非 root、``HEALTHCHECK``、``EXPOSE``）；
* 真实行为：``common/healthcheck.probe()`` 起一个真 HTTP 服务验证 200/503/500/不可达。
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common.healthcheck import ALIVE_CODES, probe


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _Handler(BaseHTTPRequestHandler):
    status = 200
    body = b'{"ok": true, "data": {"collector_ok": true}}'

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler 约定
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):   # 静音访问日志
        return


class ProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.server = HTTPServer(("127.0.0.1", cls.port), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def url(self):
        return "http://127.0.0.1:%d/api/health" % self.port

    def test_alive_codes_include_503(self):
        self.assertEqual(ALIVE_CODES, (200, 503))

    def test_200_is_alive_and_reports_collector_ok(self):
        _Handler.status = 200
        alive, detail = probe(self.url(), timeout=2)
        self.assertTrue(alive)
        self.assertIn("200", detail)
        self.assertIn("collector_ok=True", detail)

    def test_503_is_still_alive(self):
        _Handler.status = 503
        _Handler.body = b'{"ok": false, "error": "x"}'
        try:
            alive, detail = probe(self.url(), timeout=2)
            self.assertTrue(alive, "采集端未连接不应导致容器被判死")
            self.assertIn("503", detail)
        finally:
            _Handler.body = b'{"ok": true, "data": {"collector_ok": true}}'

    def test_500_is_dead(self):
        _Handler.status = 500
        try:
            alive, detail = probe(self.url(), timeout=2)
            self.assertFalse(alive)
            self.assertIn("500", detail)
        finally:
            _Handler.status = 200

    def test_connection_refused_is_dead(self):
        alive, detail = probe("http://127.0.0.1:%d/api/health" % _free_port(), timeout=1)
        self.assertFalse(alive)
        self.assertTrue(detail)


class DockerArtifactTest(unittest.TestCase):
    def setUp(self):
        self.text = _read("Dockerfile")

    def test_base_image_and_workdir(self):
        self.assertIn("FROM python:", self.text)
        self.assertIn("WORKDIR /app", self.text)

    def test_runs_as_non_root(self):
        self.assertIn("USER tm", self.text)
        self.assertIn("useradd", self.text)

    def test_healthcheck_uses_module(self):
        self.assertIn("HEALTHCHECK", self.text)
        self.assertIn("common.healthcheck", self.text)

    def test_exposes_both_ports(self):
        self.assertIn("EXPOSE 5000 9527", self.text)

    def test_no_capture_extra_in_image(self):
        self.assertNotIn("[capture]", self.text,
                         "容器里没有 Npcap，装 scapy 抓包 extra 只是增加体积")

    def test_dockerignore_excludes_local_state(self):
        ignored = _read(".dockerignore")
        for pattern in ("logs", "runtime", "dist", "*.db", "docs"):
            self.assertIn(pattern, ignored)


class ComposeArtifactTest(unittest.TestCase):
    def setUp(self):
        self.text = _read("docker-compose.yml")

    def test_two_services(self):
        self.assertIn("collector:", self.text)
        self.assertIn("ui:", self.text)

    def test_collector_runs_demo_mode(self):
        self.assertIn("--demo", self.text)
        self.assertIn("--no-capture", self.text)

    def test_shared_runtime_volume_for_token(self):
        self.assertIn("runtime:/app/runtime", self.text)

    def test_collector_listens_on_all_interfaces_inside_network(self):
        self.assertIn("TM_IPC__HOST: 0.0.0.0", self.text)

    def test_remote_writes_are_explicitly_enabled_for_demo(self):
        self.assertIn("TM_UI__ALLOW_REMOTE_WRITES", self.text)
        self.assertIn("仅演示", self.text)


class SystemdArtifactTest(unittest.TestCase):
    def load(self, name):
        return _read("deploy", "systemd", name)

    def test_collector_unit(self):
        text = self.load("traffic-monitor-collector.service")
        self.assertIn("ExecStart=", text)
        self.assertIn("tm-collector", text)
        self.assertIn("AmbientCapabilities=CAP_NET_RAW", text)
        self.assertIn("Restart=on-failure", text)
        self.assertIn("TimeoutStopSec=", text, "退出要留时间 flush 最后一个窗口")

    def test_web_unit_binds_loopback_only(self):
        text = self.load("traffic-monitor-web.service")
        self.assertIn("--host 127.0.0.1", text)
        self.assertIn("WantedBy=multi-user.target", text)

    def test_units_are_hardened(self):
        for name in ("traffic-monitor-collector.service", "traffic-monitor-web.service"):
            with self.subTest(unit=name):
                text = self.load(name)
                self.assertIn("NoNewPrivileges=yes", text)
                self.assertIn("ProtectSystem=strict", text)


class WindowsServiceScriptTest(unittest.TestCase):
    def setUp(self):
        self.text = _read("deploy", "windows", "install-service.ps1")

    def test_supports_lifecycle(self):
        for action in ("install", "uninstall", "status"):
            self.assertIn("'%s'" % action, self.text)

    def test_has_nssm_and_scheduled_task_fallback(self):
        self.assertIn("nssm", self.text.lower())
        self.assertIn("Register-ScheduledTask", self.text)

    def test_requires_admin(self):
        self.assertIn("Test-Admin", self.text)
        self.assertIn("管理员", self.text)


class DevTaskEntryTest(unittest.TestCase):
    def test_makefile_targets(self):
        text = _read("Makefile")
        for target in ("install:", "test:", "lint:", "wheel:", "doctor:", "smoke:",
                       "ui-smoke:"):
            self.assertIn(target, text)

    def test_ui_smoke_script_exists(self):
        text = _read("scripts", "ui_smoke.py")
        self.assertIn("def main", text)
        self.assertIn("TM_IPC__TOKEN_FILE", text, "冒烟脚本必须让两个进程共用令牌路径")

    def test_powershell_mirror_exists(self):
        text = _read("scripts", "dev.ps1")
        self.assertIn("ValidateSet", text)
        self.assertIn("unittest discover", text)

    def test_ci_runs_lint_and_tests(self):
        text = _read(".github", "workflows", "ci.yml")
        self.assertIn("ruff check", text)
        self.assertIn("unittest discover", text)
        self.assertIn("3.9", text)
        self.assertIn("windows-latest", text)

    def test_pre_commit_hooks(self):
        text = _read(".pre-commit-config.yaml")
        self.assertIn("ruff", text)
        self.assertIn("stages: [pre-push]", text)

    def test_license_file_exists(self):
        self.assertIn("MIT License", _read("LICENSE"))


if __name__ == "__main__":
    unittest.main()
