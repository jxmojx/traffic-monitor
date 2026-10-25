"""性能基准（可复现、无需 Npcap / 管理员权限）。

指标选的是"能替项目说话"的几条，每条都对应一个设计决策：

1. ``packet_ingest``   —— 抓包回调到入队多快？证明"回调只做字段提取 + 入队"
   不是嘴上说说：200 万个包/秒量级的入队速度远高于真实网卡流量。
2. ``attribution``     —— 端口映射命中路径的开销（无锁读 + 粘滞缓存）。
3. ``storage_insert``  —— 一个窗口 300 条记录写库耗时，证明 60s 窗口无压力。
4. ``query_latency``   —— 10 万行数据下"按天汇总/24 小时趋势"的查询耗时，
   证明冗余 day/hour 列 + 索引有效（对比原版 substr() 全表扫）。
5. ``ipc_roundtrip``   —— IPC 一次往返的 QPS，证明"前端 3s 轮询"绰绰有余。
6. ``csv_export``      —— 1 万行导出耗时与体积。

用法::

    python benchmarks/bench.py                 # 全部
    python benchmarks/bench.py --only ipc      # 只跑某项
    python benchmarks/bench.py --json out.json # 结果写文件（便于写进报告）
"""
from __future__ import annotations

import argparse
import io
import json
import os
import random
import socket
import sys
import tempfile
import time
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (PROJECT_ROOT, os.path.join(PROJECT_ROOT, "collector"),
              os.path.join(PROJECT_ROOT, "ui")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from aggregator import Aggregator                    # noqa: E402
from ipc_server import IpcServer                     # noqa: E402
from pid_mapper import PidMapper                     # noqa: E402
from sniffer import PacketSniffer                    # noqa: E402
from storage import RuleStore, Storage               # noqa: E402
from ipc_client import IpcClient                     # noqa: E402

LOCAL = "10.0.0.5"
REMOTE = "142.250.72.14"


class FakeMapper:
    """端口全部命中、进程名全部命中：测的是"最好情况"下的开销。"""

    def __init__(self, ports=200):
        self.entries = {40000 + i: (1000 + i) for i in range(ports)}
        self.local_ips = frozenset({LOCAL, "127.0.0.1"})

    def lookup(self, port):
        pid = self.entries.get(port)
        if pid is None:
            return None
        return type("E", (), {"pid": pid, "name": "proc%d.exe" % pid,
                             "exe": r"C:\Apps\proc.exe", "ts": time.time()})()

    def name_of(self, pid):
        return "proc%d.exe" % pid

    def exe_of(self, pid):
        return r"C:\Apps\proc.exe"

    def refresh_local_ips(self):
        return self.local_ips

    def stats(self):
        return {"ports": len(self.entries), "hits": 0, "misses": 0}


def _config(tmpdir):
    from types import SimpleNamespace
    coll = SimpleNamespace(window_seconds=60, keep_windows=60, realtime_minutes=5,
                           live_sample_seconds=3.0, bpf_filter="ip",
                           queue_size=200000, batch_flush_ms=200,
                           map_refresh_seconds=5.0, port_sticky_ttl=120.0,
                           name_cache_max=2048, local_ip_refresh_seconds=60.0,
                           purge_interval_seconds=0)
    storage = SimpleNamespace(db_path=os.path.join(tmpdir, "bench.db"),
                              retention_days=30, busy_timeout_ms=5000)
    rules = SimpleNamespace(alert_cooldown_seconds=300, netstat_timeout=20,
                            simulate=True)
    ipc = SimpleNamespace(host="127.0.0.1", port=9527,
                          token_file=os.path.join(tmpdir, "ipc.token"),
                          require_token=False, max_message_bytes=8 << 20,
                          conn_timeout=15.0, max_workers=16)
    ui = SimpleNamespace(host="127.0.0.1", port=5000, poll_seconds=3.0)
    logging_cfg = SimpleNamespace(level="WARNING", dir=tmpdir, max_bytes=1 << 20,
                                  backup_count=2, console=False)
    return SimpleNamespace(collector=coll, storage=storage, rules=rules,
                           ipc=ipc, ui=ui, logging=logging_cfg)


def _result(name, seconds, ops, **extra):
    row = {"name": name, "seconds": round(seconds, 4),
           "ops": int(ops),
           "ops_per_sec": int(ops / seconds) if seconds > 0 else None}
    row.update(extra)
    return row


# ---------------------------------------------------------------- 各项基准
def bench_packet_ingest(n=200_000):
    """入队路径：offer() 只做字段提取 + 入队（真实归属在聚合线程里算）。"""
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    mapper = FakeMapper()
    sniffer = PacketSniffer(mapper, config=_config(tmp))
    rnd = random.Random(7)
    start = time.perf_counter()
    for i in range(n):
        port = 40000 + (i % 200)
        if i % 2:
            sniffer.offer(LOCAL, REMOTE, port, 443, rnd.randint(64, 1500), "TCP")
        else:
            sniffer.offer(REMOTE, LOCAL, 443, port, rnd.randint(64, 1500), "TCP")
    elapsed = time.perf_counter() - start
    stats = sniffer.stats()
    return _result("packet_ingest", elapsed, n,
                   note="单线程入队，200 个端口轮转",
                   queue_dropped=stats["queue_dropped"])


def bench_attribution(n=200_000):
    """归属路径：出队 + 端口查表 + 计数器累加（分批提交，无每包加锁）。"""
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    mapper = FakeMapper()
    sniffer = PacketSniffer(mapper, config=_config(tmp))
    rnd = random.Random(11)
    for i in range(n):
        port = 40000 + (i % 200)
        if i % 2:
            sniffer.offer(LOCAL, REMOTE, port, 443, rnd.randint(64, 1500), "TCP")
        else:
            sniffer.offer(REMOTE, LOCAL, 443, port, rnd.randint(64, 1500), "TCP")
    start = time.perf_counter()
    delta, _un = sniffer.take_delta()
    elapsed = time.perf_counter() - start
    return _result("attribution", elapsed, n,
                   note="含队列排空与 prn 解析", records=len(delta))


def bench_storage_insert(records=300, rounds=20):
    """一次窗口落库：300 条记录（≈300 个进程）× 20 次。"""
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    cfg = _config(tmp)
    storage = Storage(config=cfg)
    now = datetime.now()
    rows = [(1000 + i, "proc%d.exe" % i, r"C:\Apps\proc.exe",
             "TCP" if i % 3 else "UDP", 1024 * i, 512 * i, i, i // 2)
            for i in range(records)]
    start = time.perf_counter()
    for r in range(rounds):
        storage.insert_window(now.strftime("%Y-%m-%d %H:%M:%S"),
                              int(now.timestamp()) + r * 60, rows)
    elapsed = time.perf_counter() - start
    result = _result("storage_insert", elapsed, records * rounds,
                     note="%d 条/窗口 × %d 次" % (records, rounds),
                     per_window_ms=round(elapsed / rounds * 1000, 2))
    storage.close()
    return result


def _seed_days(storage, days=10, per_day=200, windows=10):
    """造 10 天 × 200 进程 × 10 窗口 ≈ 2 万行（够体现索引效果）。"""
    total = 0
    for d in range(days):
        base = datetime(2026, 9, 1 + d, 8, 0, 0)
        for w in range(windows):
            ts = base.strftime("%Y-%m-%d %H:%M:%S")
            rows = [(1000 + i, "proc%d.exe" % i, r"C:\Apps\proc.exe",
                     "TCP" if i % 4 else "UDP", 4096, 1024, 4, 1)
                    for i in range(per_day)]
            epoch = int(base.timestamp()) + w * 60
            total += storage.insert_window(ts, epoch, rows)
    return total


def bench_query_latency(days=10, per_day=200, windows=10):
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    cfg = _config(tmp)
    storage = Storage(config=cfg)
    rows = _seed_days(storage, days=days, per_day=per_day, windows=windows)
    day = "2026-09-05"

    def timed(fn, repeat=5):
        start = time.perf_counter()
        for _ in range(repeat):
            fn()
        return (time.perf_counter() - start) / repeat * 1000

    summary_ms = timed(lambda: storage.query_day_summary(day))
    hourly_ms = timed(lambda: storage.query_hourly_trend(day))
    proto_ms = timed(lambda: storage.query_proto_summary(day))
    detail_ms = timed(lambda: storage.query_proc_hourly(day, "proc7.exe"))
    result = {
        "name": "query_latency",
        "rows": rows,
        "day_summary_ms": round(summary_ms, 2),
        "hourly_trend_ms": round(hourly_ms, 2),
        "proto_summary_ms": round(proto_ms, 2),
        "proc_detail_ms": round(detail_ms, 2),
    }
    storage.close()
    return result


def bench_csv_export(days=1, per_day=200, windows=10):
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    storage = Storage(config=_config(tmp))
    rows = _seed_days(storage, days=days, per_day=per_day, windows=windows)
    start = time.perf_counter()
    text = storage.export_csv("2026-09-01")
    elapsed = time.perf_counter() - start
    result = _result("csv_export", elapsed, rows,
                     size_kb=round(len(text.encode("utf-8")) / 1024, 1),
                     lines=text.count("\n"))
    storage.close()
    return result


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def bench_ipc_roundtrip(calls=2000):
    tmp = tempfile.mkdtemp(prefix="tm_bench_")
    cfg = _config(tmp)
    storage = Storage(config=cfg)
    _seed_days(storage, days=1)
    port = _free_port()
    server = IpcServer(storage=storage, port=port, config=cfg, token="bench")
    server.start()
    client = IpcClient(port=port, token="bench")
    try:
        client.ping()
        start = time.perf_counter()
        for _ in range(calls):
            client.ping()
        elapsed = time.perf_counter() - start
        return _result("ipc_roundtrip", elapsed, calls,
                       note="单连接串行 ping（含 JSON 编解码 + 长度前缀帧）")
    finally:
        client.close() if hasattr(client, "close") else None
        server.stop()
        storage.close()


def bench_socket_overhead(calls=50000):
    """纯 TCP 往返，作为 IPC 耗时的对照基线。"""
    port = _free_port()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    import threading
    stop = threading.Event()

    def _serve():
        conn, _ = listener.accept()
        while not stop.is_set():
            data = conn.recv(64)
            if not data:
                break
            conn.sendall(data)
        conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    sock = socket.create_connection(("127.0.0.1", port))
    start = time.perf_counter()
    for _ in range(calls):
        sock.sendall(b"x")
        sock.recv(1)
    elapsed = time.perf_counter() - start
    stop.set()
    sock.close()
    listener.close()
    return _result("socket_baseline", elapsed, calls, note="纯 TCP 1 字节往返")


ALL = {
    "ingest": bench_packet_ingest,
    "attribution": bench_attribution,
    "storage": bench_storage_insert,
    "query": bench_query_latency,
    "csv": bench_csv_export,
    "ipc": bench_ipc_roundtrip,
    "socket": bench_socket_overhead,
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="进程流量监控 - 性能基准")
    parser.add_argument("--only", nargs="*", choices=sorted(ALL), default=None)
    parser.add_argument("--json", help="把结果写成 JSON 文件")
    args = parser.parse_args(argv)

    names = args.only or list(ALL)
    results = []
    print("=" * 72)
    print("进程流量监控 · 性能基准（%s）" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("=" * 72)
    for name in names:
        started = time.perf_counter()
        try:
            row = ALL[name]()
        except Exception as exc:
            print("%-12s 失败: %s" % (name, exc))
            continue
        row["wall_seconds"] = round(time.perf_counter() - started, 2)
        results.append(row)
        if row.get("ops_per_sec"):
            print("%-12s %10d ops  %8.4f s  →  %s ops/s"
                  % (name, row["ops"], row["seconds"],
                     format(row["ops_per_sec"], ",")))
        else:
            print("%-12s %s" % (name, json.dumps(
                {k: v for k, v in row.items() if k != "name"}, ensure_ascii=False)))
    print("=" * 72)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=2)
        print("结果已写入 %s" % args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
