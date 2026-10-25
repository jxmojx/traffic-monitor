"""配置层与系统工具测试。

配置是"能部署"的第一道门槛：路径必须自动解析成绝对路径（否则从
快捷方式、计划任务、不同工作目录启动就会连到不同的库），环境变量
必须能覆盖（容器/CI 里不方便改文件），写错的字段不能把服务打挂。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (ROOT, os.path.join(ROOT, "collector")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common import config as config_mod
from common.config import (PROJECT_ROOT, Config, bootstrap_sys_path, get_config,
                           load_config, set_config)
from sysutil import is_admin, run, safe_stem


class ConfigTestBase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp = self._tmp.name
        self._env_backup = dict(os.environ)
        set_config(None)                              # 清掉单例，避免串味

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env_backup)
        set_config(None)
        self._tmp.cleanup()

    def write_config(self, payload) -> str:
        path = os.path.join(self.tmp, "config.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        return path


class TestConfigDefaults(ConfigTestBase):

    def test_defaults(self):
        cfg = load_config(os.path.join(self.tmp, "missing.json"), use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 60)
        self.assertEqual(cfg.collector.live_sample_seconds, 3.0)
        self.assertEqual(cfg.collector.port_sticky_ttl, 120.0)
        self.assertEqual(cfg.ipc.port, 9527)
        self.assertEqual(cfg.ipc.host, "127.0.0.1")
        self.assertTrue(cfg.ipc.require_token)
        self.assertEqual(cfg.storage.retention_days, 30)
        self.assertEqual(cfg.rules.alert_cooldown_seconds, 300)
        self.assertFalse(cfg.rules.simulate)

    def test_paths_are_absolute(self):
        cfg = load_config(os.path.join(self.tmp, "missing.json"), use_env=False)
        self.assertTrue(os.path.isabs(cfg.storage.db_path))
        self.assertTrue(os.path.isabs(cfg.ipc.token_file))
        self.assertTrue(os.path.isabs(cfg.logging.dir))
        self.assertTrue(cfg.storage.db_path.startswith(str(PROJECT_ROOT)))

    def test_broken_json_falls_back_to_defaults(self):
        path = os.path.join(self.tmp, "broken.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.ipc.port, 9527)

    def test_unknown_section_ignored(self):
        path = self.write_config({"nope": {"a": 1}, "collector": {"window_seconds": 30}})
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 30)


class TestConfigFile(ConfigTestBase):

    def test_partial_override(self):
        path = self.write_config({
            "collector": {"window_seconds": 15, "bpf_filter": "tcp"},
            "ipc": {"port": 9600},
            "storage": {"db_path": os.path.join(self.tmp, "custom.db")},
            "ui": {"port": 8080, "poll_seconds": 1.5},
        })
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 15)
        self.assertEqual(cfg.collector.bpf_filter, "tcp")
        self.assertEqual(cfg.collector.keep_windows, 60)     # 未写的保留默认
        self.assertEqual(cfg.ipc.port, 9600)
        self.assertEqual(cfg.ui.port, 8080)
        self.assertEqual(cfg.ui.poll_seconds, 1.5)
        self.assertTrue(cfg.storage.db_path.endswith("custom.db"))

    def test_type_coercion(self):
        path = self.write_config({"collector": {"window_seconds": "45",
                                                "live_sample_seconds": "2.5"},
                                  "ipc": {"require_token": "false"}})
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 45)
        self.assertIsInstance(cfg.collector.window_seconds, int)
        self.assertAlmostEqual(cfg.collector.live_sample_seconds, 2.5)
        self.assertFalse(cfg.ipc.require_token)

    def test_bad_value_keeps_default(self):
        path = self.write_config({"collector": {"window_seconds": "abc"}})
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 60)

    def test_dump_and_reload_roundtrip(self):
        cfg = load_config(os.path.join(self.tmp, "missing.json"), use_env=False)
        cfg.ui.port = 8123
        cfg.collector.queue_size = 1234
        out = cfg.dump(os.path.join(self.tmp, "out.json"))
        self.assertTrue(os.path.exists(str(out)))
        again = load_config(out, use_env=False)
        self.assertEqual(again.ui.port, 8123)
        self.assertEqual(again.collector.queue_size, 1234)
        self.assertEqual(again.to_dict()["ipc"]["port"], 9527)


class TestConfigEnv(ConfigTestBase):

    def test_env_override(self):
        os.environ["TM_COLLECTOR__WINDOW_SECONDS"] = "30"
        os.environ["TM_IPC__PORT"] = "9700"
        os.environ["TM_IPC__REQUIRE_TOKEN"] = "0"
        os.environ["TM_STORAGE__RETENTION_DAYS"] = "7"
        cfg = load_config(os.path.join(self.tmp, "missing.json"))
        self.assertEqual(cfg.collector.window_seconds, 30)
        self.assertEqual(cfg.ipc.port, 9700)
        self.assertFalse(cfg.ipc.require_token)
        self.assertEqual(cfg.storage.retention_days, 7)

    def test_env_beats_file(self):
        path = self.write_config({"collector": {"window_seconds": 15}})
        os.environ["TM_COLLECTOR__WINDOW_SECONDS"] = "99"
        cfg = load_config(path)
        self.assertEqual(cfg.collector.window_seconds, 99)

    def test_env_can_disable(self):
        path = self.write_config({"collector": {"window_seconds": 15}})
        os.environ["TM_COLLECTOR__WINDOW_SECONDS"] = "99"
        cfg = load_config(path, use_env=False)
        self.assertEqual(cfg.collector.window_seconds, 15)

    def test_bad_env_ignored(self):
        os.environ["TM_COLLECTOR__WINDOW_SECONDS"] = "not-a-number"
        cfg = load_config(os.path.join(self.tmp, "missing.json"))
        self.assertEqual(cfg.collector.window_seconds, 60)


class TestConfigSingleton(ConfigTestBase):

    def test_get_config_caches_and_refresh(self):
        first = get_config(refresh=True)
        self.assertIs(first, get_config())
        refreshed = get_config(refresh=True)
        self.assertIsNot(first, refreshed)

    def test_set_config_injects(self):
        cfg = load_config(os.path.join(self.tmp, "missing.json"), use_env=False)
        cfg.ipc.port = 12345
        set_config(cfg)
        self.assertIs(get_config(), cfg)

    def test_bootstrap_sys_path_idempotent(self):
        before = sys.path.count(str(PROJECT_ROOT))
        for _ in range(3):
            self.assertEqual(bootstrap_sys_path(), PROJECT_ROOT)
        self.assertEqual(sys.path.count(str(PROJECT_ROOT)), before,
                         "bootstrap_sys_path 不应重复插入项目根目录")


class TestSysutil(unittest.TestCase):

    def test_safe_stem(self):
        self.assertEqual(safe_stem("chrome.exe"), "chrome")
        self.assertEqual(safe_stem("Chrome.EXE"), "Chrome")
        self.assertEqual(safe_stem("My App 2.exe"), "My_App_2")
        self.assertEqual(safe_stem(""), "proc")
        self.assertEqual(safe_stem("a" * 100), "a" * 40)

    def test_safe_stem_is_command_safe(self):
        for name in ("进程.exe", "a&b|c.exe", "x;rm -rf.exe", "带空格 的名字.exe"):
            stem = safe_stem(name)
            self.assertTrue(stem, name)
            self.assertRegex(stem, r"^[0-9A-Za-z_.-]+$")

    def test_is_admin_returns_bool(self):
        self.assertIsInstance(is_admin(), bool)

    def test_run_captures_stdout(self):
        rc, out, err = run([sys.executable, "-c", "print('hello-ipc')"], timeout=30)
        self.assertEqual(rc, 0)
        self.assertIn("hello-ipc", out)
        self.assertEqual(err.strip(), "")

    def test_run_missing_command(self):
        rc, out, err = run(["definitely-not-a-real-command-xyz"], timeout=10)
        self.assertEqual(rc, 127)
        self.assertIn("命令不存在", err)

    def test_run_nonzero_exit(self):
        rc, out, err = run([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=30)
        self.assertEqual(rc, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
