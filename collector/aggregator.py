"""流量聚合器模块。

两条时间线互相独立：

* **落库线**（默认 60 秒一个窗口）：从抓包引擎取增量 → 写 SQLite → 触发规则检查；
* **实时线**（默认 3 秒一次）：直接对累计计数器做差得到"速率"，
  供前端展示实时曲线。

改造前的实现只有一个 60 秒窗口，实时面板拿到的其实是"最近 5 分钟的字节累计和"。
这带来两个后果：

1. 面板上写的是"实时流量"，实际是 5 分钟累计值，单位是字节而不是字节/秒，
   数值含义与标签不符；
2. 进程退出后，它在缓冲里的历史累计值还要在榜上挂最多 5 分钟
   （原开发日志里记录的 Bug② 就是这个现象，当时用"按时间过滤"缓解，
   但根本原因是这个接口混淆了"累计量"和"瞬时速率"）。

现在把两件事拆开：累计量只用于落库归档，速率只用于面板，
并且给每个进程补了单位（B/s）和归属置信度。
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

_log = logging.getLogger("collector.aggregator")
try:
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import get_config

from collector.storage import Storage
from common import metrics

_MAX_LIVE_ITEMS = 300          # 实时榜单最多保留的进程数（防异常暴涨）


class Aggregator:
    """周期聚合线程：抓包增量（落库） + 累计计数差分（实时速率）。"""

    def __init__(self, sniffer, pid_mapper, storage: Storage, rules=None,
                 window_seconds: Optional[int] = None, keep_windows: Optional[int] = None,
                 config=None):
        cfg = (config or get_config()).collector
        self.sniffer = sniffer
        self.pid_mapper = pid_mapper
        self.storage = storage
        self.rules = rules
        self.window_seconds = int(window_seconds or cfg.window_seconds)
        self.keep_windows = int(keep_windows or cfg.keep_windows)
        self.realtime_minutes = int(cfg.realtime_minutes)
        self.live_sample_seconds = float(cfg.live_sample_seconds)
        self.purge_interval = int(cfg.purge_interval_seconds)

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # 实时速率（3 秒粒度）
        self._live_lock = threading.Lock()
        self._live_items: List[Dict[str, Any]] = []
        self._live_ts = 0.0
        self._live_base: Dict[Tuple[int, str], Dict[str, int]] = {}
        self._live_base_ts = 0.0

        # 去重后的进程目录（供前端下拉选择）
        self._proc_seen: Dict[str, Dict[str, Any]] = {}

        self._stats = {
            "windows_written": 0, "records_written": 0, "last_window_ts": None,
            "last_error": None, "unattributed_bytes_window": 0,
            "purged_rows": 0,
        }
        self._started_at = time.time()

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        self.refresh_usage_from_db()
        self._thread = threading.Thread(target=self._run, name="aggregator", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def _run(self) -> None:
        last_window = time.time()
        last_live = last_window
        last_purge = last_window
        try:
            while not self._stop.wait(0.2):
                now = time.time()
                if now - last_live >= self.live_sample_seconds:
                    try:
                        self._sample_live(now)
                    except Exception as exc:               # 采样失败不能停掉采集
                        self._stats["last_error"] = "live: %s" % exc
                    last_live = now
                if now - last_window >= self.window_seconds:
                    try:
                        self._flush_window(last_window, now)
                    except Exception as exc:
                        self._stats["last_error"] = "window: %s" % exc
                        _log.error("落库失败: %s", exc)
                    last_window = now
                if self.purge_interval and now - last_purge >= self.purge_interval:
                    try:
                        self._stats["purged_rows"] += self.storage.purge_old()
                    except Exception as exc:
                        self._stats["last_error"] = "purge: %s" % exc
                    last_purge = now
        finally:
            # 线程退出前关掉"本线程"的数据库连接。
            # 不关的话，WAL 的 -shm 句柄会跟着线程对象一起悬着，
            # 表现为退出后删库/备份失败（Windows 上是 WinError 32）。
            try:
                self.storage.close()
            except Exception:
                pass

    # ------------------------------------------------------------------ 落库
    def _flush_window(self, window_start: float, window_end: float) -> int:
        source = getattr(self, "sniffer", None)
        delta, unattributed = source.take_delta() if source else ({}, {"bytes": 0})
        self._stats["unattributed_bytes_window"] = int(unattributed.get("bytes", 0))

        records: List[Tuple[Any, ...]] = []
        rule_input: List[Dict[str, Any]] = []
        for (pid, proto), counter in delta.items():
            name = self.pid_mapper.name_of(pid)
            exe = self.pid_mapper.exe_of(pid)
            records.append((pid, name, exe, proto,
                            counter["in_bytes"], counter["out_bytes"],
                            counter["in_pkts"], counter["out_pkts"]))
            self._remember_proc(name, exe, pid)
            rule_input.append({"proc_name": name, "exe": exe,
                               "bytes": counter["in_bytes"] + counter["out_bytes"]})
        if not records:
            return 0

        ts = datetime.fromtimestamp(window_end).strftime("%Y-%m-%d %H:%M:%S")
        written = self.storage.insert_window(ts, int(window_start), records)
        self._stats["windows_written"] += 1
        self._stats["records_written"] += written
        self._stats["last_window_ts"] = ts
        metrics.REGISTRY.counter("tm_windows_written_total", "已落库的聚合窗口数").inc()
        metrics.REGISTRY.counter("tm_records_written_total", "已落库的进程级记录数").inc(written)
        metrics.REGISTRY.counter(
            "tm_unattributed_bytes_total",
            "未能归属到进程的字节数（端口转发表里查不到 PID）",
        ).inc(int(unattributed.get("bytes", 0)))

        if self.rules is not None:
            try:
                self.rules.check_window(ts, rule_input)
            except Exception as exc:
                self._stats["last_error"] = "rules: %s" % exc
        return written

    def flush_now(self) -> int:
        """立即落库一个窗口（测试与退出前调用）。"""
        now = time.time()
        return self._flush_window(now - self.window_seconds, now)

    # ------------------------------------------------------------------ 实时速率
    def _sample_live(self, now: float) -> None:
        totals = self.sniffer.peek_totals() if self.sniffer else {}
        elapsed = max(now - self._live_base_ts, 1e-6) if self._live_base_ts else 0.0
        base = self._live_base

        per_proc: Dict[Tuple[int, str], Dict[str, Any]] = {}
        for (pid, proto), total in totals.items():
            prev = base.get((pid, proto)) if elapsed else None
            in_delta = total["in_bytes"] - (prev["in_bytes"] if prev else 0) if elapsed else 0
            out_delta = total["out_bytes"] - (prev["out_bytes"] if prev else 0) if elapsed else 0
            if in_delta < 0 or out_delta < 0:      # 计数器被重置（进程 PID 复用）
                in_delta = out_delta = 0
            if not in_delta and not out_delta:
                continue
            key = (pid, proto)
            per_proc[key] = {
                "pid": pid, "proto": proto,
                "in_bytes": int(in_delta), "out_bytes": int(out_delta),
                "in_rate": in_delta / elapsed if elapsed else 0.0,
                "out_rate": out_delta / elapsed if elapsed else 0.0,
            }

        items: List[Dict[str, Any]] = []
        for (pid, proto), data in per_proc.items():
            items.append({
                "pid": pid,
                "name": self.pid_mapper.name_of(pid),
                "exe": self.pid_mapper.exe_of(pid),
                "proto": proto,
                "in_bytes": data["in_bytes"],
                "out_bytes": data["out_bytes"],
                "in_rate": round(data["in_rate"], 2),
                "out_rate": round(data["out_rate"], 2),
                "total_rate": round(data["in_rate"] + data["out_rate"], 2),
            })
        items.sort(key=lambda item: item["total_rate"], reverse=True)
        items = items[:_MAX_LIVE_ITEMS]
        for item in items:
            self._remember_proc(item["name"], item.get("exe"), item["pid"])

        with self._live_lock:
            self._live_items = items
            self._live_ts = now
        self._live_base = totals
        self._live_base_ts = now

    def get_realtime(self, minutes: Optional[int] = None) -> Dict[str, Any]:
        """实时榜单（按速率降序）。minutes 参数保留以兼容旧调用。"""
        with self._live_lock:
            items = list(self._live_items)
            ts = self._live_ts
        sniffer_stats = self.sniffer.stats() if self.sniffer else {}
        return {
            "ts": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else None,
            "sample_seconds": self.live_sample_seconds,
            "items": items,
            "total_in_rate": round(sum(i["in_rate"] for i in items), 2),
            "total_out_rate": round(sum(i["out_rate"] for i in items), 2),
            "unattributed_bytes": sniffer_stats.get("unattributed_bytes", 0),
            "attribution_rate": sniffer_stats.get("attribution_rate"),
            "capture_state": sniffer_stats.get("state"),
            "queue_dropped": sniffer_stats.get("queue_dropped", 0),
        }

    # ------------------------------------------------------------------ 进程目录
    def _remember_proc(self, name: str, exe: Optional[str], pid: int) -> None:
        entry = self._proc_seen.get(name)
        now = time.time()
        if entry is None:
            if len(self._proc_seen) > 500:            # 目录本身也要有上限
                oldest = min(self._proc_seen, key=lambda k: self._proc_seen[k]["ts"])
                self._proc_seen.pop(oldest, None)
            self._proc_seen[name] = {"name": name, "exe": exe, "pid": pid, "ts": now}
        else:
            entry.update({"exe": exe or entry.get("exe"), "pid": pid, "ts": now})

    def known_processes(self) -> List[Dict[str, Any]]:
        items = sorted(self._proc_seen.values(), key=lambda i: i["ts"], reverse=True)
        return [{"name": i["name"], "exe": i["exe"]} for i in items]

    # ------------------------------------------------------------------ 规则恢复
    def refresh_usage_from_db(self) -> int:
        """启动时用数据库里的当日累计量恢复配额基数。

        改造前 ``RulesEngine.usage`` 只活在内存里：服务重启后当日用量归零，
        已经超配额的进程可以再白用一整个配额，断网规则形同虚设。
        """
        if self.rules is None:
            return 0
        try:
            today = datetime.now().strftime("%Y-%m-%d")
            usage = self.storage.usage_by_proc(today)
            return self.rules.restore_usage(usage)
        except Exception as exc:
            _log.warning("恢复用量失败: %s", exc)
            return 0

    # ------------------------------------------------------------------ 健康
    def health(self) -> Dict[str, Any]:
        return {
            "uptime_seconds": int(time.time() - self._started_at),
            "window_seconds": self.window_seconds,
            "live_sample_seconds": self.live_sample_seconds,
            "stats": dict(self._stats),
            "storage": self.storage.db_stats(),
            "capture": self.sniffer.stats() if self.sniffer else None,
            "mapper": self.pid_mapper.stats() if self.pid_mapper else None,
            "rules": self.rules.health() if self.rules else None,
        }


if __name__ == "__main__":
    # 集成测试：10 秒一个窗口，跑 30 秒 → 3 个窗口
    import time as _time

    from collector.pid_mapper import PidMapper
    from collector.sniffer import PacketSniffer

    mapper = PidMapper()
    mapper.start()
    sniffer = PacketSniffer(mapper)
    sniffer.start()
    st = Storage(db_path=os.path.join(os.path.dirname(__file__), "test_agg.db"))
    agg = Aggregator(sniffer, mapper, st, window_seconds=10, config=get_config())
    agg.start()
    print("采集 30 秒（3 个窗口）... 请持续产生流量")
    _time.sleep(30)
    agg.stop()
    sniffer.stop()
    mapper.stop()
    print("实时榜单:", agg.get_realtime()["items"][:5])
    print("健康:", agg.health()["stats"])
