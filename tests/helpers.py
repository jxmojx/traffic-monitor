"""测试公共替身：不碰真实网卡、不碰真实防火墙。"""
from __future__ import annotations

import os
import shutil
import tempfile
from types import SimpleNamespace


class Entry(SimpleNamespace):
    """PidMapper.lookup() 返回值的替身。"""


class FakeMapper:
    """端口表替身：既能当 PacketSniffer 的映射源，也能当 Aggregator 的映射源。"""

    def __init__(self, ports=None, local_ips=("10.0.0.5", "127.0.0.1")):
        self.ports = {int(k): v for k, v in (ports or {}).items()}
        self.local_ips = frozenset(local_ips)
        self.refresh_calls = 0

    def lookup(self, port):
        return self.ports.get(int(port))

    def refresh_local_ips(self):
        self.refresh_calls += 1
        return self.local_ips

    def name_of(self, pid):
        for entry in self.ports.values():
            if entry.pid == pid:
                return entry.name
        return "pid-%s" % pid

    def exe_of(self, pid):
        for entry in self.ports.values():
            if entry.pid == pid:
                return entry.exe
        return ""

    def stats(self):
        return {"ports": len(self.ports), "hit_rate": 1.0}


def fake_entry(pid, name, exe=""):
    return Entry(pid=pid, name=name, exe=exe or ("C:\\Apps\\" + name))


def collector_config(queue_size=1000, batch_flush_ms=100, bpf_filter="ip",
                     local_ip_refresh_seconds=60.0, window_seconds=60,
                     keep_windows=60, realtime_minutes=5,
                     live_sample_seconds=3.0, purge_interval_seconds=0):
    return SimpleNamespace(collector=SimpleNamespace(
        queue_size=queue_size,
        batch_flush_ms=batch_flush_ms,
        bpf_filter=bpf_filter,
        local_ip_refresh_seconds=local_ip_refresh_seconds,
        window_seconds=window_seconds,
        keep_windows=keep_windows,
        realtime_minutes=realtime_minutes,
        live_sample_seconds=live_sample_seconds,
        purge_interval_seconds=purge_interval_seconds,
    ))


class TempDir:
    """临时目录，兼容 Python 3.9。

    不用 ``tempfile.TemporaryDirectory(ignore_cleanup_errors=True)``：那个参数
    3.10 才有，3.9 上直接 ``TypeError``；而不加它的话，Windows 下如果还有
    sqlite 句柄没关，清理阶段会抛 ``PermissionError: [WinError 32]``。
    这里干脆自己删，删不掉就忽略，只保证测试结果不被临时目录干扰。
    """

    def __init__(self, prefix="tm_test_"):
        self.name = tempfile.mkdtemp(prefix=prefix)

    def path(self, *parts):
        return os.path.join(self.name, *parts)

    def cleanup(self):
        shutil.rmtree(self.name, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.cleanup()
        return False

