"""测试：配额规则与阻断状态机。

全部用假 runner / 假 admin_check，不会真的调用防火墙，
因此普通用户、无 Npcap 环境即可运行。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "collector"), os.path.join(ROOT, "ui")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from collector.rules import RULE_PREFIX, Rule, RulesEngine
from collector.storage import RuleStore

EXE = r"C:\Program Files\App\chrome.exe"
MB = 1024 * 1024


def make_config(cooldown=300, simulate=False):
    return SimpleNamespace(rules=SimpleNamespace(
        alert_cooldown_seconds=cooldown,
        netstat_timeout=5.0,
        simulate=simulate,
    ))


class FakeRunner:
    """记录每次调用的假 PowerShell。"""

    def __init__(self, rc=0, out="2", err=""):
        self.rc = rc
        self.out = out
        self.err = err
        self.calls = []

    def __call__(self, script, timeout=None):
        self.calls.append(script)
        return self.rc, self.out, self.err


class RulesTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._tmp.name, "rules.db")
        self.store = RuleStore(db_path=self.path)
        self.runner = FakeRunner()
        self.admin_ok = True
        self.engine = RulesEngine(
            store=self.store,
            config=make_config(),
            runner=self.runner,
            admin_check=lambda: self.admin_ok,
        )

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def feed(self, name, total_bytes, exe=None, ts="2026-09-24 10:00:00"):
        return self.engine.check_window(ts, [
            {"proc_name": name, "exe": exe, "bytes": total_bytes}])


class TestRuleValidation(RulesTestBase):
    def test_rejects_bad_input(self):
        self.assertFalse(self.engine.add_rule("", 10)["ok"])
        self.assertFalse(self.engine.add_rule("a.exe", "很多")["ok"])
        self.assertFalse(self.engine.add_rule("a.exe", 0)["ok"])
        self.assertFalse(self.engine.add_rule("a.exe", -5)["ok"])
        self.assertFalse(self.engine.add_rule("a.exe", 10, "kill")["ok"])

    def test_add_and_persist(self):
        result = self.engine.add_rule("chrome.exe", 100, "alert", EXE)
        self.assertTrue(result["ok"])
        self.assertEqual(result["rule"]["quota_mb"], 100)
        self.assertEqual(result["rule"]["action"], "alert")

        # 落库：换一个引擎实例仍能读到
        other = RulesEngine(store=self.store, config=make_config(),
                            runner=self.runner, admin_check=lambda: True)
        names = [r["proc_name"] for r in other.get_rules()]
        self.assertEqual(names, ["chrome.exe"])

    def test_remove_and_toggle(self):
        self.engine.add_rule("chrome.exe", 100, "alert", EXE)
        self.assertTrue(self.engine.set_enabled("chrome.exe", False)["ok"])
        self.assertFalse(self.engine.get_rules()[0]["enabled"])
        self.assertTrue(self.engine.remove_rule("chrome.exe")["ok"])
        self.assertEqual(self.engine.get_rules(), [])
        self.assertFalse(self.engine.remove_rule("chrome.exe")["removed"])


class TestQuotaDetection(RulesTestBase):
    def test_usage_accumulates_across_windows(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        self.feed("chrome.exe", 3 * MB)
        self.feed("chrome.exe", 4 * MB)
        rule = self.engine.get_rules()[0]
        self.assertEqual(rule["used_mb"], 7.0)
        self.assertEqual(rule["percent"], 70.0)

    def test_no_alert_below_quota(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        fired = self.feed("chrome.exe", 9 * MB)
        self.assertEqual(fired, [])
        self.assertEqual(self.engine.get_alerts(), [])

    def test_alert_above_quota(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        fired = self.feed("chrome.exe", 11 * MB)
        self.assertEqual(fired, ["chrome.exe"])
        alerts = self.engine.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["level"], "warning")
        self.assertIn("超过配额", alerts[0]["message"])
        # 同时写进了数据库
        self.assertEqual(len(self.store.load_alerts()), 1)

    def test_cooldown_prevents_alert_storm(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        self.feed("chrome.exe", 11 * MB)
        fired = self.feed("chrome.exe", 11 * MB)   # 冷却期内
        self.assertEqual(fired, [])
        self.assertEqual(len(self.engine.get_alerts()), 1)

    def test_disabled_rule_is_ignored(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        self.engine.set_enabled("chrome.exe", False)
        self.assertEqual(self.feed("chrome.exe", 50 * MB), [])

    def test_restore_usage_from_db(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        restored = self.engine.restore_usage({"chrome.exe": 8 * MB})
        self.assertEqual(restored, 1)
        self.assertEqual(self.engine.get_rules()[0]["used_mb"], 8.0)


class TestBlocking(RulesTestBase):
    def test_block_success(self):
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        fired = self.feed("chrome.exe", 11 * MB, exe=EXE)
        self.assertEqual(fired, ["chrome.exe"])
        self.assertTrue(self.engine.get_rules()[0]["blocked"])
        alerts = self.engine.get_alerts()
        self.assertEqual(alerts[-1]["level"], "blocked")
        self.assertIn("已通过防火墙阻断", alerts[-1]["message"])
        self.assertEqual(self.engine.health()["stats"]["blocks"], 1)
        # 规则名里带路径哈希，且建了入/出两条
        self.assertIn("_OUT", self.runner.calls[0])
        self.assertIn("_IN", self.runner.calls[0])
        self.assertIn(RULE_PREFIX, self.runner.calls[0])

    def test_block_without_admin_fails_softly(self):
        self.admin_ok = False
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        self.feed("chrome.exe", 11 * MB, exe=EXE)
        self.assertFalse(self.engine.get_rules()[0]["blocked"])
        self.assertIn("缺少管理员权限", self.engine.get_alerts()[-1]["message"])
        self.assertEqual(self.engine.health()["stats"]["block_failures"], 1)

    def test_block_without_exe_path_fails(self):
        self.engine.add_rule("nosuchproc.exe", 10, "block", None)
        self.feed("nosuchproc.exe", 11 * MB)
        self.assertIn("找不到该进程的可执行文件路径",
                      self.engine.get_alerts()[-1]["message"])

    def test_readback_verification_catches_silent_failure(self):
        """防火墙命令返回 0 但一条规则都没建出来时必须判定失败。"""
        self.runner.out = "0"
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        self.feed("chrome.exe", 11 * MB, exe=EXE)
        self.assertFalse(self.engine.get_rules()[0]["blocked"])
        self.assertIn("回读校验失败", self.engine.get_alerts()[-1]["message"])

    def test_dry_run_never_touches_firewall(self):
        engine = RulesEngine(store=self.store, config=make_config(),
                             runner=self.runner, admin_check=lambda: True,
                             dry_run=True)
        engine.add_rule("chrome.exe", 10, "block", EXE)
        engine.check_window("2026-09-24 10:00:00",
                            [{"proc_name": "chrome.exe", "exe": EXE, "bytes": 11 * MB}])
        self.assertEqual(self.runner.calls, [])
        self.assertFalse(engine.get_rules()[0]["blocked"])
        self.assertIn("演练模式", engine.get_alerts()[-1]["message"])


class TestUnblock(RulesTestBase):
    def test_unblock_clears_state_and_usage(self):
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        self.feed("chrome.exe", 11 * MB, exe=EXE)
        result = self.engine.unblock("chrome.exe")
        self.assertTrue(result["ok"])
        self.assertFalse(self.engine.get_rules()[0]["blocked"])
        self.assertEqual(self.engine.get_rules()[0]["used_mb"], 0)
        self.assertEqual(self.engine.get_alerts()[-1]["level"], "info")
        self.assertEqual(self.engine.health()["blocked"], [])

    def test_can_block_again_after_unblock(self):
        """改造前的老问题：解除阻断后 _last_alert 里残留记录，
        再也不会重新触发。这里必须能再次阻断。"""
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        self.feed("chrome.exe", 11 * MB, exe=EXE)
        self.engine.unblock("chrome.exe")
        fired = self.feed("chrome.exe", 11 * MB, exe=EXE)
        self.assertEqual(fired, ["chrome.exe"], "解除阻断后应当可以再次触发")
        self.assertTrue(self.engine.get_rules()[0]["blocked"])

    def test_unblock_does_not_reset_when_cooldown_untouched(self):
        self.engine.add_rule("chrome.exe", 10, "alert", EXE)
        self.feed("chrome.exe", 11 * MB)
        self.engine.unblock("chrome.exe")
        # alert 类的冷却不受 unblock 影响，仍在冷却期内
        self.assertEqual(self.feed("chrome.exe", 11 * MB), [])


class TestPersistence(RulesTestBase):
    def test_blocked_state_survives_restart(self):
        self.engine.add_rule("chrome.exe", 10, "block", EXE)
        self.feed("chrome.exe", 11 * MB, exe=EXE)

        revived = RulesEngine(store=self.store, config=make_config(),
                              runner=self.runner, admin_check=lambda: True)
        self.assertIn("chrome.exe", revived.health()["blocked"])
        self.assertEqual(len(revived.get_alerts()), 1)

    def test_rule_name_is_path_sensitive(self):
        a = RulesEngine.rule_name("chrome.exe", r"C:\A\chrome.exe")
        b = RulesEngine.rule_name("chrome.exe", r"C:\B\chrome.exe")
        self.assertNotEqual(a, b, "同名不同路径必须是两条防火墙规则")
        self.assertEqual(a, RulesEngine.rule_name("chrome.exe", r"C:\A\chrome.exe"))
        self.assertTrue(a.startswith(RULE_PREFIX))

    def test_rule_object(self):
        rule = Rule("a.exe", 2.5, "nonsense", exe=EXE)
        self.assertEqual(rule.action, "alert", "非法动作要回落到 alert")
        self.assertEqual(rule.quota_bytes, int(2.5 * MB))
        self.assertEqual(rule.to_dict()["quota_mb"], 2.5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
