"""规则引擎模块：配额判定 + 告警 + 断网控制。

改造前这一块有三个会让功能"看起来有、实际不生效"的问题：

1. **规则和告警只在内存里**：服务一重启，用户配好的配额全部消失，
   当日累计用量归零，已经超额的进程可以再白用一整个配额。
   → 现在落入 SQLite（``rules`` / ``alerts`` 表），启动时恢复规则，
   并以数据库里当天的真实用量作为配额基数。
2. **"解除断网"后再也不会重新断网**：原实现用
   ``{a['proc_name'] for a in alerts if a.get('action')=='block'}``
   反推"当前已阻断"的集合。解绑时只删了防火墙规则，告警记录里的
   ``action='block'`` 还在，于是引擎一直认为该进程处于阻断状态，
   再超额也不会重新执行阻断。
   → 现在用独立的 ``_blocked`` 状态表显式维护，解除时清状态、重置用量。
3. **阻断无法确认**：``netsh add rule`` 只看返回码，规则名还只按进程名生成
   （同名不同路径的进程会互相覆盖），也不拦截已建立的连接。
   → 现在按"可执行文件路径"生成带哈希的规则名（互不干扰），
   用 ``New-NetFirewallRule`` 建出/入两个方向，建完用
   ``Get-NetFirewallRule`` 回读校验，再关闭该进程所有存量 TCP 连接，
   并保留对 v1 旧规则名（``TM_Block_<进程名>``）的清理逻辑。
"""
from __future__ import annotations

import hashlib
import logging
import os
import sys
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import get_config

import psutil

from collector.storage import RuleStore
from collector.sysutil import is_admin, run_powershell, safe_stem
from common import metrics

VALID_ACTIONS = ("alert", "block")
RULE_PREFIX = "TM_Block_"
_MAX_MEMORY_ALERTS = 500

_log = logging.getLogger("collector.rules")


class Rule:
    """一条配额规则"""

    __slots__ = ("proc_name", "quota_mb", "action", "enabled", "exe")

    def __init__(self, proc_name: str, quota_mb: float, action: str = "alert",
                 enabled: bool = True, exe: Optional[str] = None):
        self.proc_name = proc_name
        self.quota_mb = float(quota_mb)
        self.action = action if action in VALID_ACTIONS else "alert"
        self.enabled = bool(enabled)
        self.exe = exe

    @property
    def quota_bytes(self) -> int:
        return int(self.quota_mb * 1024 * 1024)

    def to_dict(self) -> Dict[str, Any]:
        return {"proc_name": self.proc_name,
                "quota_mb": round(self.quota_mb, 2),
                "action": self.action,
                "enabled": self.enabled,
                "exe": self.exe}


class RulesEngine:
    """规则管理与周期检查。"""

    def __init__(self, store: Optional[RuleStore] = None, config=None,
                 runner: Optional[Callable[[str, float], Tuple[int, str, str]]] = None,
                 admin_check: Optional[Callable[[], bool]] = None,
                 dry_run: bool = False):
        cfg = (config or get_config()).rules
        self.store = store or RuleStore()
        self.alert_cooldown = int(cfg.alert_cooldown_seconds)
        self.cmd_timeout = float(cfg.netstat_timeout)
        self.dry_run = bool(dry_run or cfg.simulate)

        self._runner = runner or run_powershell
        self._admin_check = admin_check or is_admin

        self.lock = threading.RLock()
        self.rules: Dict[str, Rule] = {}
        self.alerts: List[Dict[str, Any]] = []
        self.usage: Dict[str, int] = {}
        self._blocked: Dict[str, Dict[str, Any]] = {}
        self._last_alert: Dict[Tuple[str, str], float] = {}
        self._backend = "powershell"
        self._last_error: Optional[str] = None
        self._stats = {"checks": 0, "alerts": 0, "blocks": 0, "unblocks": 0,
                       "block_failures": 0}
        self._load_rules()
        self._load_alerts()

    # ------------------------------------------------------------------ 载入
    def _load_rules(self) -> None:
        try:
            for row in self.store.load_rules():
                rule = Rule(row["proc_name"], row["quota_mb"], row["action"],
                            bool(row["enabled"]), row.get("exe"))
                self.rules[rule.proc_name] = rule
        except Exception as exc:
            self._last_error = "载入规则失败: %s" % exc

    def _load_alerts(self) -> None:
        try:
            rows = self.store.load_alerts(_MAX_MEMORY_ALERTS)
            self.alerts = list(rows)
            # 重启后让最近被阻断的进程保持"已阻断"状态，避免重复执行
            for row in rows:
                if row.get("action") == "block" and row.get("level") == "blocked":
                    self._blocked.setdefault(row["proc_name"],
                                             {"ts": row["ts"], "exe": None})
        except Exception as exc:
            self._last_error = "载入告警失败: %s" % exc

    def restore_usage(self, usage: Dict[str, int]) -> int:
        """用数据库里当天的累计量恢复配额基数。"""
        if not usage:
            return 0
        with self.lock:
            self.usage.update({name: int(value) for name, value in usage.items()})
        return len(usage)

    # ------------------------------------------------------------------ 规则管理
    def add_rule(self, proc_name: Any, quota_mb: Any, action: str = "alert",
                 exe: Optional[str] = None) -> Dict[str, Any]:
        name = str(proc_name or "").strip()
        if not name:
            return {"ok": False, "err": "进程名不能为空"}
        try:
            quota = float(quota_mb)
        except (TypeError, ValueError):
            return {"ok": False, "err": "配额必须是数字"}
        if quota <= 0:
            return {"ok": False, "err": "配额必须大于 0 MB"}
        if action not in VALID_ACTIONS:
            return {"ok": False, "err": "动作只能是 alert 或 block"}
        rule = Rule(name, quota, action, True, exe)
        with self.lock:
            self.rules[name] = rule
        try:
            self.store.save_rule(name, quota, rule.action, exe)
        except Exception as exc:
            return {"ok": False, "err": "规则保存失败: %s" % exc}
        # 新增规则时如果该进程已被阻断，先解除，避免规则改动后行为不一致
        if name in self._blocked:
            self.unblock(name)
        return {"ok": True, "rule": rule.to_dict()}

    def remove_rule(self, proc_name: Any) -> Dict[str, Any]:
        name = str(proc_name or "").strip()
        with self.lock:
            existed = self.rules.pop(name, None) is not None
        try:
            self.store.delete_rule(name)
        except Exception as exc:
            return {"ok": False, "err": "规则删除失败: %s" % exc}
        if name in self._blocked:
            self.unblock(name)
        return {"ok": True, "removed": existed}

    def set_enabled(self, proc_name: str, enabled: bool) -> Dict[str, Any]:
        with self.lock:
            rule = self.rules.get(proc_name)
            if rule is None:
                return {"ok": False, "err": "规则不存在"}
            rule.enabled = bool(enabled)
            snapshot = rule.to_dict()
        self.store.save_rule(snapshot["proc_name"], snapshot["quota_mb"],
                             snapshot["action"], snapshot["exe"], snapshot["enabled"])
        return {"ok": True, "rule": snapshot}

    def get_rules(self) -> List[Dict[str, Any]]:
        with self.lock:
            items = []
            for rule in self.rules.values():
                item = rule.to_dict()
                item["used_mb"] = round(self.usage.get(rule.proc_name, 0) / 1024 / 1024, 2)
                item["percent"] = (round(self.usage.get(rule.proc_name, 0)
                                         / rule.quota_bytes * 100, 1)
                                   if rule.quota_bytes else 0)
                item["blocked"] = rule.proc_name in self._blocked
                items.append(item)
            return sorted(items, key=lambda i: i["proc_name"])

    def get_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self.lock:
            return list(self.alerts[-limit:])

    # ------------------------------------------------------------------ 周期检查
    def check_window(self, ts: str, records: List[Dict[str, Any]]) -> List[str]:
        """一个聚合窗口结束后的配额检查。

        records: [{'proc_name':..., 'exe':..., 'bytes': int}, ...]
        """
        fired: List[str] = []
        with self.lock:
            self._stats["checks"] += 1
            for record in records:
                name = record.get("proc_name")
                if not name:
                    continue
                self.usage[name] = self.usage.get(name, 0) + int(record.get("bytes") or 0)
                rule = self.rules.get(name)
                if rule is not None and record.get("exe") and not rule.exe:
                    rule.exe = record["exe"]      # 顺手补全可执行文件路径
            for name, rule in list(self.rules.items()):
                if not rule.enabled:
                    continue
                used = self.usage.get(name, 0)
                if used <= rule.quota_bytes:
                    continue
                if name in self._blocked:
                    continue
                if self._in_cooldown(name, rule.action):
                    continue
                self._fire(ts, name, used, rule)
                fired.append(name)
        return fired

    def _in_cooldown(self, name: str, action: str) -> bool:
        last = self._last_alert.get((name, action))
        return bool(last and time.time() - last < self.alert_cooldown)

    def _fire(self, ts: str, name: str, used: int, rule: Rule) -> None:
        quota_mb = rule.quota_bytes / 1024 / 1024
        message = ("进程 %s 当日流量 %.1fMB 超过配额 %.1fMB"
                   % (name, used / 1024 / 1024, quota_mb))
        level = "warning"

        if rule.action == "block":
            ok, detail = self._apply_block(name, rule.exe)
            if ok:
                self._blocked[name] = {"ts": ts, "rule_name": detail, "exe": rule.exe}
                message += "，已通过防火墙阻断其网络访问并断开存量连接"
                level = "blocked"
                self._stats["blocks"] += 1
            else:
                message += "，断网未生效（%s）" % detail
                self._stats["block_failures"] += 1

        self._last_alert[(name, rule.action)] = time.time()
        self._stats["alerts"] += 1
        metrics.REGISTRY.counter("tm_rule_alerts_total", "规则触发的告警数",
                                 action=rule.action).inc()
        if level == "blocked":
            metrics.REGISTRY.counter("tm_rule_blocks_total", "成功断网的次数").inc()
        # 用日志而不是 print：以计划任务运行时没有控制台，print 的消息会直接丢失；
        # 写成日志才能进 logs/collector.log 供事后排查。
        _log.warning("%s（%s，当日 %.1fMB / 配额 %.1fMB）",
                     message, rule.action, used / 1024 / 1024, quota_mb)
        record = {"ts": ts, "proc_name": name, "message": message,
                  "level": level, "action": rule.action}
        with self.lock:
            self.alerts.append(record)
            if len(self.alerts) > _MAX_MEMORY_ALERTS:
                self.alerts = self.alerts[-_MAX_MEMORY_ALERTS:]
        try:
            self.store.add_alert(ts, name, message, level, rule.action)
        except Exception as exc:
            self._last_error = "告警落库失败: %s" % exc

    # ------------------------------------------------------------------ 防火墙
    @staticmethod
    def rule_name(proc_name: str, exe: Optional[str]) -> str:
        """按"进程名 + 可执行路径哈希"生成规则名。

        只用进程名会导致两个问题：同名不同路径的进程互相覆盖；
        不同用户的同名程序共用一条规则。
        """
        digest = hashlib.sha1((exe or proc_name).encode("utf-8", "replace")).hexdigest()[:8]
        return "%s%s_%s" % (RULE_PREFIX, safe_stem(proc_name), digest)

    def _apply_block(self, name: str, exe: Optional[str]) -> Tuple[bool, str]:
        if self.dry_run:
            return False, "演练模式，未调用防火墙"
        if not self._admin_check():
            return False, "缺少管理员权限"
        exe = exe or self._find_exe_path(name)
        if not exe:
            return False, "找不到该进程的可执行文件路径"
        if not os.path.isabs(exe):
            return False, "可执行文件路径不是绝对路径"

        rn = self.rule_name(name, exe)
        safe_exe = exe.replace("'", "''")
        script = (
            "$ProgressPreference='SilentlyContinue';"
            "New-NetFirewallRule -DisplayName '{rn}_OUT' -Direction Outbound"
            " -Program '{exe}' -Action Block -Profile Any -ErrorAction Stop | Out-Null;"
            "New-NetFirewallRule -DisplayName '{rn}_IN' -Direction Inbound"
            " -Program '{exe}' -Action Block -Profile Any -ErrorAction Stop | Out-Null;"
            "(Get-NetFirewallRule -DisplayName '{rn}_*' -ErrorAction Stop"
            " | Measure-Object).Count"
        ).format(rn=rn, exe=safe_exe)

        rc, out, err = self._runner(script, self.cmd_timeout)
        if rc != 0:
            # PowerShell 不可用时退回 netsh（老系统的兜底路径）
            ok, detail = self._block_with_netsh(rn, exe, out + err)
            if ok:
                self._kill_connections(name)
            return ok, detail

        try:
            created = int(str(out).strip().splitlines()[-1])
        except (ValueError, IndexError):
            created = 0
        if created < 2:
            return False, "防火墙规则回读校验失败（仅创建 %d 条）" % created

        self._kill_connections(name)
        return True, rn

    def _block_with_netsh(self, rn: str, exe: str, detail: str = "") -> Tuple[bool, str]:
        from collector.sysutil import run

        self._backend = "netsh"
        for direction in ("out", "in"):
            rc, out, err = run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 "name=%s_%s" % (rn, direction.upper()),
                 "dir=%s" % direction, "program=%s" % exe,
                 "action=block", "enable=yes", "profile=any"],
                timeout=self.cmd_timeout)
            if rc != 0:
                return False, "netsh 失败: %s" % (err or out or detail).strip()[:120]
        return True, rn

    def _kill_connections(self, name: str) -> None:
        """防火墙只拦新建连接，已建立的 keep-alive 会长连着继续跑，必须主动断开。"""
        pids = []
        for proc in psutil.process_iter(["name"]):
            try:
                if proc.info["name"] == name:
                    pids.append(proc.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not pids:
            return
        script = ";".join(
            "Get-NetTCPConnection -OwningProcess %d -ErrorAction SilentlyContinue"
            " | Remove-NetTCPConnection -Confirm:$false -ErrorAction SilentlyContinue" % pid
            for pid in pids)
        self._runner(script, self.cmd_timeout)

    @staticmethod
    def _find_exe_path(name: str) -> Optional[str]:
        for proc in psutil.process_iter(["name", "exe"]):
            try:
                if proc.info["name"] == name and proc.info["exe"]:
                    return proc.info["exe"]
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return None

    def unblock(self, proc_name: Any) -> Dict[str, Any]:
        """解除阻断：删规则 + 清状态 + 重置当日用量。

        重置用量的原因：如果不重置，"解除断网"之后下一秒的窗口检查
        会发现用量依然超标，立刻又把进程断掉，用户点了按钮却毫无效果。
        """
        name = str(proc_name or "").strip()
        if not name:
            return {"ok": False, "err": "进程名不能为空"}
        exe = None
        with self.lock:
            state = self._blocked.get(name)
            if state:
                exe = state.get("exe")
            rule = self.rules.get(name)
            if rule is not None and not exe:
                exe = rule.exe
        exe = exe or self._find_exe_path(name)

        removed = self._remove_firewall_rules(name, exe)
        with self.lock:
            self._blocked.pop(name, None)
            self.usage[name] = 0
            self._last_alert.pop((name, "block"), None)
            self._stats["unblocks"] += 1
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        message = "已解除进程 %s 的网络阻断%s，并重置其当日累计用量" % (
            name, "（清除防火墙规则）" if removed else "（未发现残留规则）")
        with self.lock:
            self.alerts.append({"ts": ts, "proc_name": name, "message": message,
                                "level": "info", "action": "unblock"})
        try:
            self.store.add_alert(ts, name, message, "info", "unblock")
        except Exception as exc:
            self._last_error = "告警落库失败: %s" % exc
        return {"ok": True, "removed_rules": removed}

    def _remove_firewall_rules(self, name: str, exe: Optional[str]) -> int:
        if self.dry_run or not self._admin_check():
            return 0
        stem = safe_stem(name)
        script = (
            "$ProgressPreference='SilentlyContinue';"
            "$r = 0;"
            "foreach ($p in @('{pfx}{stem}_*','{pfx}{stem}')) {{"
            "  try {{ $rules = Get-NetFirewallRule -DisplayName $p -ErrorAction SilentlyContinue;"
            "    if ($rules) {{ $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue;"
            "                   $r += @($rules).Count }} }} catch {{ }} }};"
            "$r"
        ).format(pfx=RULE_PREFIX, stem=stem)
        rc, out, _err = self._runner(script, self.cmd_timeout)
        removed = 0
        if rc == 0:
            try:
                removed = int(str(out).strip().splitlines()[-1])
            except (ValueError, IndexError):
                removed = 0
        if removed == 0:
            # v1 的规则名不带哈希，直接按老名字删一遍，避免升级后残留
            from collector.sysutil import run
            run(["netsh", "advfirewall", "firewall", "delete", "rule",
                 "name=%s%s" % (RULE_PREFIX, stem)], timeout=self.cmd_timeout)
        return removed

    # ------------------------------------------------------------------ 健康
    def health(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "rules": len(self.rules),
                "blocked": sorted(self._blocked.keys()),
                "alerts": len(self.alerts),
                "admin": self._admin_check(),
                "dry_run": self.dry_run,
                "firewall_backend": self._backend,
                "stats": dict(self._stats),
                "last_error": self._last_error,
            }


if __name__ == "__main__":
    # 独立自测：不触发真实防火墙（dry_run），只验证判定与状态机
    engine = RulesEngine(dry_run=True)
    print("新增规则:", engine.add_rule("test.exe", 1, "alert"))
    print("规则列表:", engine.get_rules())
    engine.check_window("2026-09-24 17:00:00", [
        {"proc_name": "test.exe", "exe": None, "bytes": 800 * 1024},
        {"proc_name": "test.exe", "exe": None, "bytes": 700 * 1024},
    ])
    print("告警:", engine.get_alerts())
    print("健康:", engine.health())
    engine.remove_rule("test.exe")
