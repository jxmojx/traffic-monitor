"""端口 → 进程 映射表模块。

原理：``psutil.net_connections()`` 能给出 (本机地址, 远端地址, 状态, PID)，
抓包只能看到端口号，因此需要一张"端口 → 进程"的表把流量归属到具体应用。

相比改造前的版本，这里修掉了四个实际会吃到亏的问题：

1. **短连接漏归属**：映射表每 5 秒整体重建，端口一关闭立刻从表里消失，
   而它最后几个包可能还在路上。现在引入"粘滞缓存"——已知映射在 TTL
   （默认 120s）内保持有效，端口消失不立即删除。
2. **无锁读路径**：重建时先在本地字典组装，最后一次性替换引用。
   CPython 下引用赋值是原子的，抓包线程查表无需抢锁，
   把每包一次的锁竞争从热路径上摘掉。
3. **进程名缓存无上限**：原实现 ``name_cache`` 只增不减，长时间驻留会缓慢泄漏。
   现在按 LRU 上限淘汰。
4. **只记录进程名**：防火墙按程序路径阻断更准确（同名不同路径的进程会被误伤），
   因此映射值扩展为 (pid, 进程名, 可执行文件路径)。
"""
from __future__ import annotations
import logging

import os
import sys
import threading
import time
from collections import OrderedDict, namedtuple
from typing import Callable, Dict, Iterable, Optional, Tuple


_log = logging.getLogger("collector.pid_mapper")
try:  # 让本文件可以被单独执行（python pid_mapper.py）用于自测
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import bootstrap_sys_path, get_config

import psutil

# (pid, 进程名, 可执行文件路径, 最后观测时间)
Entry = namedtuple("Entry", "pid name exe ts")


class PidMapper:
    """维护 本地端口 → (pid, 进程名, exe) 的映射表，后台线程周期刷新。"""

    def __init__(self, refresh_interval: Optional[float] = None,
                 sticky_ttl: Optional[float] = None,
                 name_cache_max: Optional[int] = None,
                 source: Optional[Callable[[], Iterable[Tuple[int, int]]]] = None,
                 config=None):
        cfg = (config or get_config()).collector
        self.refresh_interval = float(
            refresh_interval if refresh_interval is not None else cfg.map_refresh_seconds)
        self.sticky_ttl = float(
            sticky_ttl if sticky_ttl is not None else cfg.port_sticky_ttl)
        self.name_cache_max = int(
            name_cache_max if name_cache_max is not None else cfg.name_cache_max)

        # 端口 → Entry；整体替换，读路径不加锁
        self.port_map: Dict[int, Entry] = {}
        self._write_lock = threading.Lock()
        self._name_cache: "OrderedDict[int, Tuple[str, Optional[str]]]" = OrderedDict()
        self._local_ips: frozenset = frozenset()
        self._source = source or _source_from_psutil

        self._stats = {"refreshes": 0, "ports": 0, "lookups": 0, "hits": 0,
                       "misses": 0, "errors": 0}
        self._stats_lock = threading.Lock()

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.refresh_local_ips()

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> None:
        try:
            self.refresh()          # 立即填表，避免启动后头几秒"无归属"
        except Exception as exc:    # 单次快照失败不能让采集服务起不来
            self._bump("errors")
            _log.warning("首次刷新失败: %s", exc)
        self._thread = threading.Thread(target=self._refresh_loop,
                                        name="pid-mapper", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _refresh_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh()
            except Exception as exc:  # 单轮失败不能把整个后台线程带走
                self._bump("errors")
                _log.warning("刷新失败: %s", exc)
            # 用 wait 代替 sleep，停止信号可以立刻生效
            self._stop.wait(self.refresh_interval)

    # ------------------------------------------------------------------ 刷新
    def refresh(self) -> None:
        """重建映射表（与未过期的粘滞条目合并）。"""
        now = time.time()
        fresh: Dict[int, Entry] = {}
        for port, pid in self._source():
            if not port or not pid:
                continue
            name, exe = self._proc_info(pid)
            fresh[port] = Entry(pid, name, exe, now)

        with self._write_lock:
            merged: Dict[int, Entry] = {}
            # 1) 本次快照优先
            merged.update(fresh)
            # 2) 旧的但没过期的条目补位（短连接的"回声"）
            for port, entry in self.port_map.items():
                if port in merged:
                    continue
                if now - entry.ts <= self.sticky_ttl:
                    merged[port] = entry
            self.port_map = merged        # 引用整体替换：读路径无锁
            self._stats["refreshes"] += 1
            self._stats["ports"] = len(merged)

    # ------------------------------------------------------------------ 查询
    def lookup(self, port: int) -> Optional[Entry]:
        """根据本地端口查询 (pid, name, exe)，查不到返回 None。"""
        entry = self.port_map.get(port)
        with self._stats_lock:
            self._stats["lookups"] += 1
            if entry is None:
                self._stats["misses"] += 1
            else:
                self._stats["hits"] += 1
        return entry

    def lookup_pid(self, port: int) -> Optional[int]:
        entry = self.port_map.get(port)
        return entry.pid if entry else None

    def name_of(self, pid: int) -> str:
        """按 PID 取进程名（带 LRU 缓存）。"""
        cached = self._name_cache.get(pid)
        if cached is not None:
            self._name_cache.move_to_end(pid)
            return cached[0]
        return self._proc_info(pid)[0]

    # 兼容旧调用点（原代码里聚合器/规则引擎都直接用了这个私有方法）
    _get_proc_name = name_of

    def exe_of(self, pid: int) -> Optional[str]:
        return self._proc_info(pid)[1]

    def _proc_info(self, pid: int) -> Tuple[str, Optional[str]]:
        cached = self._name_cache.get(pid)
        if cached is not None:
            self._name_cache.move_to_end(pid)
            return cached
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe = None   # 系统进程常常读不到路径，不影响流量归属
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            name, exe = "unknown(%s)" % pid, None
        self._name_cache[pid] = (name, exe)
        if len(self._name_cache) > self.name_cache_max:
            self._name_cache.popitem(last=False)   # LRU 淘汰最久未用的
        return name, exe

    # ------------------------------------------------------------------ 本机 IP
    def refresh_local_ips(self) -> frozenset:
        """本机所有网卡 IPv4 地址，用于判断数据包方向。"""
        ips = {"127.0.0.1"}
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if addr.family == 2 and addr.address:   # AF_INET
                        ips.add(addr.address)
        except Exception:
            # 极端情况下 psutil 取网卡信息失败，退回主机名解析
            import socket
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                    ips.add(info[4][0])
            except OSError:
                pass
        self._local_ips = frozenset(ips)
        return self._local_ips

    @property
    def local_ips(self) -> frozenset:
        return self._local_ips

    # ------------------------------------------------------------------ 统计
    def _bump(self, key: str) -> None:
        with self._stats_lock:
            self._stats[key] = self._stats.get(key, 0) + 1

    def stats(self) -> Dict[str, object]:
        with self._stats_lock:
            data = dict(self._stats)
        lookups = data.get("lookups", 0)
        data["hit_rate"] = round(data.get("hits", 0) / lookups, 4) if lookups else None
        data["local_ips"] = sorted(self._local_ips)
        return data


def _source_from_psutil():
    for conn in psutil.net_connections(kind="inet"):
        if conn.laddr and conn.pid:
            yield conn.laddr.port, conn.pid


if __name__ == "__main__":
    import time as _time

    mapper = PidMapper()
    mapper.refresh()
    print("本机 IP:", sorted(mapper.local_ips))
    print("当前映射到 %d 个端口：" % len(mapper.port_map))
    for port, entry in list(mapper.port_map.items())[:20]:
        print("  端口 %-6d -> %-28s (PID %-6d) %s" %
              (port, entry.name, entry.pid, entry.exe or "-"))
