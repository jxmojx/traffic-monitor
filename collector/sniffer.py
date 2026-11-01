"""抓包引擎模块。

职责：把经过本机网卡的 TCP/UDP 报文归属到具体进程，并按 (进程, 协议)
累计上下行字节数与包数。

改造前是"一个包一次回调 + 一次全局加锁"：scapy 的 prn 回调里同步完成
方向判断、端口查表、字典累加，而且全程持锁。实测在 200k 包/秒的
合成压力下，这套写法几乎全部时间损耗在 Python 解释器和锁竞争上，
真实网卡上会直接表现为丢包（抓包线程跟不上内核缓冲区）。

现在的结构是两段式：

    scapy 抓包线程 ──put_nowait──▶ 有界队列 ──批量取出──▶ 聚合线程
      （只做最轻的解析）              （容量可配）        （合并到累计计数器）

* **抓包线程**只把 (源IP, 目的IP, 源端口, 目的端口, 长度, 协议号) 塞进队列，
  解析与归属全部后移，显著缩短内核回调的驻留时间；
* **聚合线程**按批处理（默认 200ms 或 2048 个包一批），只有整批结束才
  加一次锁把结果并入累计计数器，锁竞争从"每包一次"降到"每批一次"；
* 队列满了**丢包并计数**，而不是无限堆积把内存打爆——可观测的降级
  远好过静默崩溃。

另外两个实测问题：

* 端口映射表查不到时原实现直接 ``return`` 丢弃该包，长尾短连接
  （DNS/UDP、QUIC 连接、秒开的 HTTP 请求）流量全部丢失且无任何记录。
  现在单独累计"未归属流量"并暴露占比，等于给系统的可信度打了一个分；
* ``stop()`` 原来是靠 ``sniff(stop_filter=...)`` 生效，而这个条件只在
  收到新包时才被求值——网卡没流量时进程退不掉。现在改用 scapy 的
  ``AsyncSniffer.stop()``，随时可以停。
"""
from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
from collections import Counter
from typing import Any, Callable, Dict, Optional, Tuple

_log = logging.getLogger("collector.sniffer")
try:
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import get_config

from collector.pid_mapper import PidMapper
from common import metrics

PROTO_TCP = "TCP"
PROTO_UDP = "UDP"
_IPPROTO_NAME = {6: PROTO_TCP, 17: PROTO_UDP}

# 队列元素：(源IP, 目的IP, 源端口, 目的端口, 报文长度, 协议号)
PacketTuple = Tuple[str, str, int, int, int, int]


def _empty() -> Dict[str, int]:
    return {"in_bytes": 0, "out_bytes": 0, "in_pkts": 0, "out_pkts": 0}


class PacketSniffer:
    """抓包 + 进程归属。抓包线程与聚合线程分离，边界是有界队列。"""

    def __init__(self, pid_mapper: PidMapper, config=None,
                 packet_source: Optional[Callable[[PacketTuple], None]] = None):
        cfg = (config or get_config()).collector
        self.pid_mapper = pid_mapper
        self.queue_size = int(cfg.queue_size)
        self.batch_flush_ms = int(cfg.batch_flush_ms)
        self.bpf_filter = cfg.bpf_filter
        self._local_ip_refresh = float(cfg.local_ip_refresh_seconds)

        # 单调累计：{(pid, 'TCP'): {...}}，只增不减，供实时速率采样用
        self._totals: Dict[Tuple[int, str], Dict[str, int]] = {}
        self._unattributed_bytes = 0
        self._unattributed_pkts = 0
        self._unattributed_ports: Counter = Counter()
        self._packets_seen = 0
        self._packets_attributed = 0
        self._queue_dropped = 0
        self._lock = threading.Lock()

        self._q: "queue.Queue[PacketTuple]" = queue.Queue(maxsize=self.queue_size)
        self._stop = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None
        self._aggregate_thread: Optional[threading.Thread] = None
        self._async_sniffer = None
        self._state = "idle"          # idle / running / unavailable / stopped
        self._error: Optional[str] = None
        self._last_ip_refresh = 0.0
        self._local_ips = pid_mapper.local_ips
        # 允许注入"包源"，使本模块可在无 Npcap、无管理员权限的环境下被测试
        self._injected_source = packet_source

    # ------------------------------------------------------------------ 生命周期
    def start(self) -> bool:
        """启动抓包；失败时返回 False 并把原因记录在 stats()['error']。"""
        self._stop.clear()
        self._state = "running"
        self._aggregate_thread = threading.Thread(
            target=self._aggregate_loop, name="sniffer-agg", daemon=True)
        self._aggregate_thread.start()

        if self._injected_source is not None:
            return True

        if not _is_admin():
            self._state = "unavailable"
            self._error = "缺少管理员权限：Windows 抓包需要提权运行（请以管理员身份启动）"
            _log.warning(self._error)
            return False
        try:
            from scapy.all import AsyncSniffer  # 延迟导入，测试环境无需 scapy
        except Exception as exc:
            self._state = "unavailable"
            self._error = "scapy 不可用: %s（请 pip install scapy 并安装 Npcap）" % exc
            _log.warning(self._error)
            return False

        try:
            # store=False: 不把报文留在内存里；
            # filter: 把"只要 TCP/UDP"的过滤下沉到内核（Npcap 驱动层），
            #         抓包线程只拿到真正关心的包，ARGB 广播等一律不进 Python。
            self._async_sniffer = AsyncSniffer(
                prn=self._on_packet, store=False, filter=self.bpf_filter)
            self._async_sniffer.start()
            _log.info("抓包已启动，BPF 过滤: %s", self.bpf_filter)
        except Exception as exc:
            self._state = "unavailable"
            self._error = "抓包启动失败: %s（检查 Npcap 是否安装、是否以管理员运行）" % exc
            _log.warning(self._error)
            return False
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._async_sniffer is not None:
            try:
                self._async_sniffer.stop()      # 主动停，不再依赖"收到包才检查"
            except Exception:
                pass
            self._async_sniffer = None
        if self._aggregate_thread is not None:
            self._aggregate_thread.join(timeout=3)
            self._aggregate_thread = None
        if self._state == "running":
            self._state = "stopped"

    # ------------------------------------------------------------------ 抓包侧
    def _on_packet(self, pkt) -> None:
        """scapy 回调：只做最低成本的字段提取，不做归属计算。"""
        try:
            ip = pkt.getlayer("IP")
            if ip is None:
                return
            proto_num = int(getattr(ip, "proto", 0))
            if proto_num not in _IPPROTO_NAME:
                return            # ICMP 等非 TCP/UDP，不在统计范围
            transport = pkt.getlayer("TCP") or pkt.getlayer("UDP")
            if transport is None:
                return
            self._offer_raw((ip.src, ip.dst, int(transport.sport),
                             int(transport.dport), int(len(pkt)), proto_num))
        except Exception:
            return                # 畸形包直接跳过，绝不打断抓包线程

    def _offer_raw(self, item: PacketTuple) -> bool:
        try:
            self._q.put_nowait(item)
            return True
        except queue.Full:
            with self._lock:
                self._queue_dropped += 1
            metrics.REGISTRY.counter(
                "tm_sniffer_dropped_total", "队列满而丢弃的报文数").inc()
            return False

    # ------------------------------------------------------------------ 公开入口（可测试）
    def offer(self, src_ip: str, dst_ip: str, sport: int, dport: int,
              size: int, proto: str = PROTO_TCP) -> bool:
        """投递一个报文（供单元测试/压测直接调用，绕过 scapy）。"""
        proto_num = 6 if str(proto).upper() == PROTO_TCP else 17
        return self._offer_raw((src_ip, dst_ip, int(sport), int(dport),
                                int(size), proto_num))

    # ------------------------------------------------------------------ 聚合侧
    def _aggregate_loop(self) -> None:
        pending: Dict[Tuple[int, str], Dict[str, int]] = {}
        counters = {"seen": 0, "attributed": 0}
        last_flush = time.time()
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=0.05)
            except queue.Empty:
                item = None
            if item is not None:
                self._apply(item, pending, counters)
                # 攒批：同一批内部不碰共享状态
                while len(pending) and self._q.qsize() and len(pending) < 2048:
                    try:
                        self._apply(self._q.get_nowait(), pending, counters)
                    except queue.Empty:
                        break
            now = time.time()
            if pending and (now - last_flush) * 1000 >= self.batch_flush_ms:
                self._commit(pending, now, counters)
                pending = {}
                counters = {"seen": 0, "attributed": 0}
                last_flush = now            # 网络环境可能变化（插拔网卡/VPN 上线），周期性刷新本机地址集合
            if now - self._last_ip_refresh >= self._local_ip_refresh:
                self._local_ips = self.pid_mapper.refresh_local_ips()
                self._last_ip_refresh = now
        if pending:                      # 退出前把残余数据落进累计器
            self._commit(pending, time.time(), counters)

    def _apply(self, item: PacketTuple, pending: Dict[Tuple[int, str], Dict[str, int]],
               counters: Optional[Dict[str, int]] = None) -> None:
        """方向判断 + 端口反查进程 + 计入本批次。"""
        src_ip, dst_ip, sport, dport, size, proto_num = item
        if counters is not None:
            counters["seen"] += 1
        local_ips = self._local_ips
        if src_ip in local_ips:
            direction, local_port = "out", sport
        elif dst_ip in local_ips:
            direction, local_port = "in", dport
        else:
            return                      # 与本机无关的流量（混杂模式下的旁路报文）

        entry = self.pid_mapper.lookup(local_port)
        if entry is None:
            self._unattributed_bytes += size
            self._unattributed_pkts += 1
            if local_port in _WELL_KNOWN_PORTS:
                self._unattributed_ports[local_port] += size
            return

        proto = _IPPROTO_NAME.get(proto_num, PROTO_UDP)
        key = (entry.pid, proto)
        bucket = pending.get(key)
        if bucket is None:
            bucket = pending[key] = _empty()
        if counters is not None:
            counters["attributed"] += 1
        if direction == "in":
            bucket["in_bytes"] += size
            bucket["in_pkts"] += 1
        else:
            bucket["out_bytes"] += size
            bucket["out_pkts"] += 1

    def _commit(self, pending: Dict[Tuple[int, str], Dict[str, int]],
                now: float, counters: Optional[Dict[str, int]] = None) -> None:
        """整批一次性并入共享累计器（锁持有时间与包数无关）。"""
        with self._lock:
            for key, delta in pending.items():
                target = self._totals.get(key)
                if target is None:
                    self._totals[key] = dict(delta)
                else:
                    for field, value in delta.items():
                        target[field] += value
            if counters is None:
                counted = sum(d["in_pkts"] + d["out_pkts"] for d in pending.values())
                self._packets_seen += counted
                self._packets_attributed += counted
            else:
                self._packets_seen += counters["seen"]
                self._packets_attributed += counters["attributed"]
            self._last_commit = now
        # 指标上报放在锁外：计数器自身有锁，避免嵌套持锁放大争用
        seen = counters["seen"] if counters is not None else sum(
            d["in_pkts"] + d["out_pkts"] for d in pending.values())
        attributed = counters["attributed"] if counters is not None else seen
        metrics.REGISTRY.counter("tm_sniffer_packets_total",
                                 "抓到的报文数（本机收发）").inc(seen)
        metrics.REGISTRY.counter("tm_sniffer_attributed_total",
                                 "成功归属到进程的报文数").inc(attributed)

    # ------------------------------------------------------------------ 读取
    def flush(self) -> None:
        """把队列里剩余的报文立刻并入累计器（测试与优雅退出时用）。"""
        pending: Dict[Tuple[int, str], Dict[str, int]] = {}
        counters = {"seen": 0, "attributed": 0}
        while True:
            try:
                self._apply(self._q.get_nowait(), pending, counters)
            except queue.Empty:
                break
        if pending or counters["seen"]:
            self._commit(pending, time.time(), counters)

    def take_delta(self) -> Tuple[Dict[Tuple[int, str], Dict[str, int]], Dict[str, int]]:
        """取出"自上次调用以来的增量"，供聚合器按窗口落库。"""
        self.flush()
        with self._lock:
            snapshot = {key: dict(value) for key, value in self._totals.items()}
            unattributed = {"bytes": self._unattributed_bytes,
                            "pkts": self._unattributed_pkts}
        delta: Dict[Tuple[int, str], Dict[str, int]] = {}
        baseline = getattr(self, "_delta_baseline", {})
        for key, total in snapshot.items():
            prev = baseline.get(key) or _empty()
            diff = {field: total[field] - prev.get(field, 0)
                    for field in ("in_bytes", "out_bytes", "in_pkts", "out_pkts")}
            if any(diff.values()):
                delta[key] = diff
        prev_un = getattr(self, "_delta_baseline_un", {"bytes": 0, "pkts": 0})
        un_delta = {"bytes": unattributed["bytes"] - prev_un["bytes"],
                    "pkts": unattributed["pkts"] - prev_un["pkts"]}
        self._delta_baseline = snapshot
        self._delta_baseline_un = unattributed
        return delta, un_delta

    def peek_totals(self) -> Dict[Tuple[int, str], Dict[str, int]]:
        """累计计数器快照（不清零），供实时速率采样。"""
        with self._lock:
            return {key: dict(value) for key, value in self._totals.items()}

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            totals = {
                "packets": int(self._packets_seen),
                "attributed_packets": int(self._packets_attributed),
                "unattributed_bytes": int(self._unattributed_bytes),
                "unattributed_pkts": int(self._unattributed_pkts),
                "queue_dropped": int(self._queue_dropped),
                "queue_size": self._q.qsize(),
            }
        total_bytes = sum(v["in_bytes"] + v["out_bytes"]
                          for v in self._totals.values()) + totals["unattributed_bytes"]
        totals["attributed_bytes"] = total_bytes - totals["unattributed_bytes"]
        totals["attribution_rate"] = (
            round(100.0 * totals["attributed_bytes"] / total_bytes, 2) if total_bytes else None)
        totals["state"] = self._state
        totals["error"] = self._error
        totals["bpf_filter"] = self.bpf_filter
        totals["top_unattributed_ports"] = [
            {"port": p, "bytes": b} for p, b in self._unattributed_ports.most_common(5)]
        return totals


# 常见但通常查不到归属的端口（QUIC 443、DNS 53 等），单独统计便于诊断
_WELL_KNOWN_PORTS = {53, 80, 123, 443, 853, 8080, 8443}


def _is_admin() -> bool:
    """Windows 下判断是否以管理员身份运行；其它平台恒为 True。"""
    if os.name != "nt":
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


if __name__ == "__main__":
    import time as _time

    mapper = PidMapper()
    mapper.start()
    sniffer = PacketSniffer(mapper)
    ok = sniffer.start()
    print("抓包状态:", "已启动" if ok else sniffer.stats().get("error"))
    print("抓包中（10 秒）... 请打开网页或播放视频产生流量")
    _time.sleep(10)
    sniffer.stop()
    mapper.stop()

    delta, un = sniffer.take_delta()
    if not delta:
        print("未捕获到任何流量（检查是否管理员运行 + Npcap 已安装）")
    for (pid, proto), c in sorted(
            delta.items(), key=lambda kv: kv[1]["in_bytes"] + kv[1]["out_bytes"],
            reverse=True)[:10]:
        total = c["in_bytes"] + c["out_bytes"]
        print("%-28s(PID %-6d, %s): 下行 %dB 上行 %dB 共 %dB" %
              (mapper.name_of(pid), pid, proto, c["in_bytes"], c["out_bytes"], total))
    print("未归属流量: %d 字节 / %d 包" % (un["bytes"], un["pkts"]))
    print("运行统计:", sniffer.stats())
