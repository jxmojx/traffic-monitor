"""测试：SQLite 持久化层（聚合查询 / 旧表迁移 / 导出 / 保留策略）。"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "collector"), os.path.join(ROOT, "ui")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from collector.storage import SCHEMA_VERSION, RuleStore, Storage

TS_FORMAT = "%Y-%m-%d %H:%M:%S"


def epoch_of(ts: str) -> int:
    """把 "2026-09-24 10:00:00" 转成 epoch。

    Storage.insert_window 用 window_epoch 推导 day/hour 两个冗余列，
    测试必须传真实 epoch，否则数据会落到 1970-01-01。
    """
    return int(datetime.strptime(ts, TS_FORMAT).timestamp())


def _record(pid=100, name="chrome.exe", exe=r"C:\Apps\chrome.exe",
            proto="TCP", inb=1000, outb=500, inp=10, outp=5):
    return (pid, name, exe, proto, inb, outb, inp, outp)


class StorageTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "traffic.db")
        self.storage = Storage(db_path=self.db_path, retention_days=30)

    def tearDown(self):
        self.storage.close()
        self._tmp.cleanup()

    def push(self, ts, records):
        self.storage.insert_window(ts, epoch_of(ts), records)


class TestSchema(StorageTestBase):
    def test_schema_version_and_indexes(self):
        self.assertEqual(self.storage.schema_version, SCHEMA_VERSION)
        names = {row[0] for row in self.storage.query(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertIn("idx_day", names)
        self.assertIn("idx_pid_ts", names)

    def test_wal_enabled(self):
        rows = self.storage.query("PRAGMA journal_mode")
        self.assertEqual(str(rows[0][0]).lower(), "wal")

    def test_migrates_v1_database(self):
        """旧版库只有 ts/pid/proc_name/... 五列，必须原地升级且数据不丢。"""
        path = os.path.join(self._tmp.name, "legacy.db")
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE traffic_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                pid INTEGER,
                proc_name TEXT,
                in_bytes INTEGER DEFAULT 0,
                out_bytes INTEGER DEFAULT 0,
                in_pkts INTEGER DEFAULT 0,
                out_pkts INTEGER DEFAULT 0
            );
            INSERT INTO traffic_stats (ts, pid, proc_name, in_bytes, out_bytes, in_pkts, out_pkts)
            VALUES ('2026-09-24 10:05:00', 42, 'wechat.exe', 2048, 1024, 3, 2);
            """
        )
        conn.commit()
        conn.close()

        migrated = Storage(db_path=path, retention_days=30)
        try:
            self.assertEqual(migrated.schema_version, SCHEMA_VERSION)
            rows = migrated.query_day_summary("2026-09-24")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["proc_name"], "wechat.exe")
            self.assertEqual(rows[0]["in_bytes"], 2048)
            # 新列被回填
            row = migrated.query(
                "SELECT day, hour, window_epoch, proto FROM traffic_stats")[0]
            self.assertEqual(row[0], "2026-09-24")
            self.assertEqual(row[1], "10")
            self.assertGreater(row[2], 0)
            self.assertEqual(row[3], "TCP")
            hours = migrated.query_hourly_trend("2026-09-24")
            self.assertEqual(hours[10]["in_bytes"], 2048)
        finally:
            migrated.close()


class TestQueries(StorageTestBase):
    def test_day_summary_aggregates_and_sorts(self):
        self.push("2026-09-24 10:00:00", [
            _record(pid=100, name="chrome.exe", inb=1000, outb=500),
            _record(pid=100, name="chrome.exe", inb=1000, outb=500),
            _record(pid=200, name="qq.exe", inb=100000, outb=0, proto="UDP"),
        ])
        rows = self.storage.query_day_summary("2026-09-24")
        self.assertEqual([r["proc_name"] for r in rows], ["qq.exe", "chrome.exe"])
        chrome = rows[1]
        self.assertEqual(chrome["in_bytes"], 2000)
        self.assertEqual(chrome["out_bytes"], 1000)
        self.assertEqual(chrome["exe"], r"C:\Apps\chrome.exe")

    def test_day_summary_proto_filter(self):
        self.push("2026-09-24 10:00:00", [
            _record(name="chrome.exe", proto="TCP", inb=1000),
            _record(name="chrome.exe", proto="UDP", inb=300),
        ])
        tcp = self.storage.query_day_summary("2026-09-24", "TCP")
        self.assertEqual(tcp[0]["in_bytes"], 1000)
        udp = self.storage.query_day_summary("2026-09-24", "UDP")
        self.assertEqual(udp[0]["in_bytes"], 300)

    def test_proto_summary(self):
        self.push("2026-09-24 10:00:00", [
            _record(proto="TCP", inb=100, outb=10),
            _record(proto="UDP", inb=200, outb=20),
        ])
        rows = {r["proto"]: r for r in self.storage.query_proto_summary("2026-09-24")}
        self.assertEqual(rows["TCP"]["in_bytes"], 100)
        self.assertEqual(rows["UDP"]["out_bytes"], 20)

    def test_hourly_trend_is_24_rows(self):
        self.push("2026-09-24 03:10:00", [_record(inb=4096)])
        hours = self.storage.query_hourly_trend("2026-09-24")
        self.assertEqual(len(hours), 24)
        self.assertEqual(hours[3]["in_bytes"], 4096)
        self.assertEqual(hours[4]["in_bytes"], 0)
        self.assertEqual([h["hour"] for h in hours[:3]], ["00", "01", "02"])

    def test_proc_hourly_detail(self):
        self.push("2026-09-24 08:00:00", [
            _record(name="chrome.exe", proto="TCP", inb=500),
            _record(name="chrome.exe", proto="UDP", inb=700),
            _record(name="other.exe", inb=999),
        ])
        detail = self.storage.query_proc_hourly("2026-09-24", "chrome.exe")
        self.assertEqual(len(detail["hours"]), 24)
        self.assertEqual(detail["hours"][8]["in_bytes"], 1200)
        self.assertIn("TCP", detail["protocols"])
        self.assertEqual(detail["protocols"]["UDP"]["in_bytes"], 700)

    def test_all_dates_desc(self):
        for day in ("2026-09-20", "2026-09-24", "2026-09-28"):
            self.push(day + " 01:00:00", [_record()])
        self.assertEqual(self.storage.all_dates(), ["2026-09-28", "2026-09-24", "2026-09-20"])

    def test_usage_by_proc(self):
        self.push("2026-09-24 01:00:00", [
            _record(name="chrome.exe", inb=1000, outb=1000),
            _record(name="qq.exe", inb=500, outb=0),
        ])
        usage = self.storage.usage_by_proc("2026-09-24")
        self.assertEqual(usage["chrome.exe"], 2000)
        self.assertEqual(usage["qq.exe"], 500)

    def test_query_recent_window(self):
        now = datetime.now()
        fresh = now.strftime(TS_FORMAT)
        stale = (now - timedelta(hours=2)).strftime(TS_FORMAT)
        self.push(fresh, [_record(inb=7777)])
        self.push(stale, [_record(inb=1111)])
        rows = self.storage.query_recent(300)
        self.assertEqual(sum(r["in_bytes"] for r in rows), 7777)

    def test_query_by_date(self):
        self.push("2026-09-24 01:00:00", [_record(name="a.exe")])
        self.push("2026-09-25 01:00:00", [_record(name="b.exe")])
        rows = self.storage.query_by_date("2026-09-24")
        self.assertEqual([r["proc_name"] for r in rows], ["a.exe"])


class TestExport(StorageTestBase):
    def test_csv_has_bom_and_header(self):
        self.push("2026-09-24 01:00:00", [_record(inb=1234)])
        text = self.storage.export_csv("2026-09-24")
        self.assertTrue(text.startswith("\ufeff"), "CSV 缺少 BOM，Excel 打开会乱码")
        first_line = text.lstrip("\ufeff").splitlines()[0]
        for column in ("时间", "进程名", "下行字节"):
            self.assertIn(column, first_line)
        self.assertIn("chrome.exe", text)
        self.assertIn("1234", text)

    def test_export_empty_date_still_has_header(self):
        text = self.storage.export_csv("2000-01-01")
        self.assertTrue(text.startswith("\ufeff"))
        self.assertEqual(len(text.lstrip("\ufeff").strip().splitlines()), 1)


class TestRetention(StorageTestBase):
    def test_purge_old_rows(self):
        old_day = (datetime.now() - timedelta(days=45)).strftime("%Y-%m-%d")
        today = datetime.now().strftime("%Y-%m-%d")
        self.push(old_day + " 01:00:00", [_record()])
        self.push(today + " 01:00:00", [_record()])
        removed = self.storage.purge_old()
        self.assertEqual(removed, 1)
        self.assertEqual([r["day"] for r in self.storage.query("SELECT day FROM traffic_stats")],
                         [today])

    def test_db_stats(self):
        self.push("2026-09-24 01:00:00", [_record(), _record(name="qq.exe")])
        info = self.storage.db_stats()
        self.assertEqual(info["rows"], 2)
        self.assertEqual(info["first_day"], "2026-09-24")
        self.assertGreater(info["size_bytes"], 0)


class TestRuleStore(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._tmp.name, "rules.db")
        self.store = RuleStore(db_path=self.path)

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def test_rule_crud(self):
        self.store.save_rule("chrome.exe", 100, "alert", r"C:\chrome.exe")
        rows = self.store.load_rules()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["quota_mb"], 100)
        self.assertTrue(rows[0]["enabled"])

        self.store.save_rule("chrome.exe", 200, "block", r"C:\chrome.exe")   # upsert
        rows = self.store.load_rules()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["quota_mb"], 200)
        self.assertEqual(rows[0]["action"], "block")

        self.store.save_rule("qq.exe", 50, "alert")
        self.assertEqual(len(self.store.load_rules()), 2)

        self.store.delete_rule("chrome.exe")
        self.assertEqual([r["proc_name"] for r in self.store.load_rules()], ["qq.exe"])

    def test_alerts_roundtrip(self):
        self.store.add_alert("2026-09-24 10:00:00", "chrome.exe", "超配额", "blocked", "block")
        alerts = self.store.load_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["level"], "blocked")
        self.assertEqual(alerts[0]["proc_name"], "chrome.exe")
        self.store.clear_alerts("chrome.exe")
        self.assertEqual(self.store.load_alerts(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
