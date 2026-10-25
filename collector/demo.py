"""演示模式：不装 Npcap、不要管理员权限，也能把整条链路跑起来。

为什么需要它：

* 任务书要求"可在普通环境演示"，但真实抓包在 Windows 上必须提权 +
  Npcap 驱动，答辩机、评审老师的电脑、CI 环境往往两样都没有；
* 端口映射（pid_mapper）与聚合落库（aggregator）是本人负责的模块，
  它们的正确性不该被"有没有驱动"绑架。

做法：给 ``PidMapper`` 注入一个假的端口表（把真实存在的进程 PID 绑到
40000+ 的虚构本地端口），再由一个后台线程按固定速率往 ``PacketSniffer``
喂构造好的报文。也就是说——**除了"包从哪来"这一层，下游全部是真实代码**：
真实的队列、真实的批量提交、真实的 SQLite 落库、真实的 IPC 与页面。

用 ``python collector/main.py --demo`` 启动即可。
"""
from __future__ import annotations
import logging

import os
import random
import threading
import time
from typing import Dict, List, Optional, Tuple


_log = logging.getLogger("collector.demo")
try:
    import psutil
except Exception:                                     # pragma: no cover
    psutil = None

# 演示用的"外部地址"，只用来模拟方向（是不是本机 IP 决定上行/下行）
_REMOTE = ("142.250.72.14", "104.18.32.7", "20.205.243.166", "8.8.4.4",
           "151.101.64.81", "183.60.82.98")

# 优先挑这些常见的联网进程，让演示画面更像真实场景
_PREFERRED = ("chrome", "msedge", "firefox", "qq", "wechat", "wxwork", "steam",
              "code", "python", "cloudmusic", "thunder", "dingtalk", "telegram",
              "discord", "explorer", "svchost")

# 这些是系统进程：挑出来既不像"用户应用"，名字也容易让人以为程序出错了
_SKIP = {"system", "registry", "memory compression", "smss", "csrss", "wininit",
         "winlogon", "services", "lsass", "fontdrvhost", "dwm", "conhost",
         "svchost", "ctfmon", "sihost", "taskhostw", "runtimebroker", "spoolsv",
         "audiodg", "searchindexer", "securityhealthservice", "msmpeng", "nissrv"}


class DemoTraffic:
    """把"虚构的进程流量"喂进真实的抓包/聚合链路。"""

    def __init__(self, mapper, sniffer, rate: int = 60, seed: Optional[int] = 20260924,
                 config=None):
        self.mapper = mapper
        self.sniffer = sniffer
        self.rate = max(1, int(rate))          # 每秒喂多少个"批次"
        self._rand = random.Random(seed)
        self._lock = threading.Lock()
        self._entries: List[Dict[str, object]] = []   # [{port,pid,name,in_bps,out_bps}]
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stats = {"batches": 0, "packets": 0, "bytes": 0, "picks": 0}

    # ------------------------------------------------------------------ 端口表
    def _pick_processes(self) -> List[Dict[str, object]]:
        """挑几个真实存在的进程，给它们分配虚构的本地端口。"""
        picked: List[Dict[str, object]] = []
        seen = set()
        if psutil is not None:
            try:
                table: Dict[str, int] = {}
                for proc in psutil.process_iter(["pid", "name"]):
                    name = (proc.info.get("name") or "").lower()
                    pid = proc.info.get("pid")
                    if not name or not pid:
                        continue
                    stem = name[:-4] if name.endswith(".exe") else name
                    if stem in seen or stem in _SKIP:
                        continue
                    seen.add(stem)
                    table[stem] = int(pid)
                ordered = [n for n in _PREFERRED if n in table]
                ordered += [n for n in table if n not in ordered]
                for idx, stem in enumerate(ordered[:8]):
                    picked.append({"port": 40000 + idx, "pid": table[stem],
                                   "name": stem + ".exe"})
            except Exception:
                picked = []
        if not picked:                          # 极端情况（无 psutil）也要能演示
            picked = [{"port": 40000 + i, "pid": 1000 + i,
                       "name": name + ".exe"}
                      for i, name in enumerate(("chrome", "steam", "code", "qq"))]

        for item in picked:
            # 每个进程给一个固定的平均速率，界面上的柱子就有高有低
            item["in_bps"] = self._rand.choice((8_000, 30_000, 90_000, 240_000))
            item["out_bps"] = self._rand.choice((2_000, 12_000, 45_000, 120_000))
        return picked

    def source(self):
        """给 PidMapper 注入的映射源：(本地端口, PID)。"""
        with self._lock:
            entries = list(self._entries)
        self._stats["picks"] += 1
        return [(int(e["port"]), int(e["pid"])) for e in entries]

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        with self._lock:
            self._entries = self._pick_processes()
        names = ", ".join(str(e["name"]) for e in self._entries)
        _log.info("演示进程: %s", names)
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="demo-traffic",
                                        daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def stats(self) -> Dict[str, object]:
        return dict(self._stats)

    # ------------------------------------------------------------------ 造流量
    def _local_ip(self) -> str:
        ips = self.mapper.local_ips or frozenset()
        for ip in ips:
            if not ip.startswith("127."):
                return str(ip)
        return "192.168.1.100"

    def _loop(self) -> None:
        local = self._local_ip()
        interval = 1.0 / self.rate
        while not self._stop.is_set():
            try:
                with self._lock:
                    entries = list(self._entries)
                for item in entries:
                    self._emit(item, local, interval)
                self._stats["batches"] += 1
            except Exception as exc:            # 演示线程不能把服务带崩
                _log.warning("生成流量失败: %s", exc)
            self._stop.wait(interval)

    def _emit(self, item: Dict[str, object], local: str, interval: float) -> None:
        port = int(item["port"])                # type: ignore[arg-type]
        remote_ip = self._rand.choice(_REMOTE)
        remote_port = self._rand.choice((80, 443, 443, 443, 5222, 8080, 3478))
        proto = "UDP" if remote_port in (3478, 5353) else "TCP"

        # 每个批次发 1~3 个包，平均吞吐≈ item 里设定的 B/s
        for direction, key in (("in", "in_bps"), ("out", "out_bps")):
            budget = float(item[key]) * interval          # type: ignore[arg-type]
            budget *= self._rand.uniform(0.4, 1.6)
            count = max(1, int(budget // 900) + 1)
            per = max(64, int(budget / count)) + self._rand.randint(0, 64)
            for _ in range(count):
                if self._stop.is_set():
                    return
                if direction == "in":
                    self.sniffer.offer(remote_ip, local, remote_port, port, per, proto)
                else:
                    self.sniffer.offer(local, remote_ip, port, remote_port, per, proto)
                self._stats["packets"] += 1
                self._stats["bytes"] += per
