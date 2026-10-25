"""持久化模块（SQLite）。

改造前的问题和对应处理：

1. **表结构不支持多维分析**：只有 ts/pid/name/四个计数列，做"按小时""按协议"
   统计只能靠 ``substr(ts,12,2)``，每次都要全表扫字符串。
   现在把 ``day`` / ``hour`` / ``window_epoch`` / ``exe`` / ``proto`` 冗余成列，
   查询变成走索引的等值匹配。
2. **老数据库无法平滑升级**：新增列后老库直接报 "no such column"。
   现在启动时读 ``PRAGMA table_info`` 自动 ``ALTER TABLE`` 补列并按 ts 回填，
   历史数据一条不丢。
3. **读写互相阻塞**：默认 rollback journal 下，写事务会阻塞读事务，
   前端正在查历史时落库会抛 ``database is locked``。
   现在开 WAL：读不阻塞写、写不阻塞读。
4. **每次操作新建连接**：连接建立与 PRAGMA 都要重跑，且没有 busy_timeout。
   现在线程本地连接 + ``busy_timeout``，每个线程一份连接，线程安全且开销为 0。
5. **数据库无限增长**：原有实现只写不删，按 60 秒一个窗口、每窗口数十进程估算，
   一天约 2~4 万行，一年就是千万行。现在按 ``retention_days`` 定期清理。
6. **CSV 用 Excel 打开中文乱码**：原来按 UTF-8 无 BOM 输出。
   现在写 ``utf-8-sig`` 并补上协议、路径等列。
"""
from __future__ import annotations

import csv
import io
import os
import sqlite3
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    from common.config import bootstrap_sys_path, get_config
    bootstrap_sys_path()
except ImportError:  # pragma: no cover
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from common.config import get_config

SCHEMA_VERSION = 2

_TRAFFIC_TABLE = """
CREATE TABLE IF NOT EXISTS traffic_stats (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT    NOT NULL,             -- 窗口时间 'YYYY-MM-DD HH:MM:SS'
    day          TEXT    NOT NULL,             -- 冗余日期，走索引
    hour         TEXT    NOT NULL,             -- 冗余小时 '00'~'23'
    window_epoch INTEGER NOT NULL,             -- 窗口起始 unix 秒
    pid          INTEGER NOT NULL,
    proc_name    TEXT    NOT NULL,
    exe          TEXT,
    proto        TEXT    NOT NULL DEFAULT 'TCP',
    in_bytes     INTEGER DEFAULT 0,
    out_bytes    INTEGER DEFAULT 0,
    in_pkts      INTEGER DEFAULT 0,
    out_pkts     INTEGER DEFAULT 0
);
"""

_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_ts        ON traffic_stats(ts);",
    "CREATE INDEX IF NOT EXISTS idx_day       ON traffic_stats(day);",
    "CREATE INDEX IF NOT EXISTS idx_pid_ts    ON traffic_stats(pid, ts);",
    "CREATE INDEX IF NOT EXISTS idx_proc_day  ON traffic_stats(proc_name, day);",
)

_RULES_TABLE = """
CREATE TABLE IF NOT EXISTS rules (
    proc_name  TEXT PRIMARY KEY,
    quota_mb   REAL NOT NULL,
    action     TEXT NOT NULL DEFAULT 'alert',
    enabled    INTEGER NOT NULL DEFAULT 1,
    exe        TEXT,
    created_at TEXT NOT NULL
);
"""

_ALERTS_TABLE = """
CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    proc_name TEXT NOT NULL,
    message   TEXT NOT NULL,
    level     TEXT NOT NULL DEFAULT 'warning',
    action    TEXT NOT NULL DEFAULT 'alert'
);
"""

_META_TABLE = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

# 老库（v1）缺失的列 → (列名, 列定义, 回填表达式)
_MIGRATIONS: Sequence[Tuple[str, str, Optional[str]]] = (
    ("day", "TEXT NOT NULL DEFAULT ''", "substr(ts, 1, 10)"),
    ("hour", "TEXT NOT NULL DEFAULT ''", "substr(ts, 12, 2)"),
    ("window_epoch", "INTEGER NOT NULL DEFAULT 0",
     "CAST(strftime('%s', ts) AS INTEGER)"),
    ("exe", "TEXT", None),
    ("proto", "TEXT NOT NULL DEFAULT 'TCP'", None),
)


class _Database:
    """线程本地连接的 SQLite 基类。"""

    def __init__(self, db_path: str, busy_timeout_ms: int = 5000):
        self.db_path = str(db_path)
        self.busy_timeout_ms = int(busy_timeout_ms)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()

    # ------------------------------------------------------------------ 连接
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=self.busy_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=%d" % self.busy_timeout_ms)
        try:
            # WAL：读不阻塞写，写不阻塞读；后台落库时前端查询不会 database is locked
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.DatabaseError:
            pass          # 只读介质或网络盘可能不支持，降级即可
        return conn

    def conn(self) -> sqlite3.Connection:
        """取当前线程的连接，没有就建一个。"""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            finally:
                self._local.conn = None

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        conn = self.conn()
        with conn:                     # 自动 commit / rollback
            return conn.execute(sql, tuple(params))

    def query(self, sql: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
        return self.conn().execute(sql, tuple(params)).fetchall()


class Storage(_Database):
    """流量明细存储：写入、多维查询、导出、保留策略。"""

    def __init__(self, db_path: Optional[str] = None, retention_days: Optional[int] = None,
                 config=None):
        cfg = (config or get_config()).storage
        super().__init__(db_path or cfg.db_path,
                         busy_timeout_ms=cfg.busy_timeout_ms)
        self.retention_days = int(
            retention_days if retention_days is not None else cfg.retention_days)
        self._init_db()

    # ------------------------------------------------------------------ 建表 / 迁移
    def _init_db(self) -> None:
        conn = self.conn()
        with conn:
            conn.execute(_TRAFFIC_TABLE)
            conn.execute(_RULES_TABLE)
            conn.execute(_ALERTS_TABLE)
            conn.execute(_META_TABLE)
            # 必须先补列再建索引：v1 老表的 day/hour 列还不存在，
            # 先建索引会直接报 "no such column: day"。
            self._migrate(conn)
            conn.execute(
                "INSERT INTO meta(k, v) VALUES('schema_version', ?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (str(SCHEMA_VERSION),),
            )

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """给 v1 老表补齐新列（幂等）。"""
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(traffic_stats)")}
        for column, ddl, backfill in _MIGRATIONS:
            if column in existing:
                continue
            conn.execute("ALTER TABLE traffic_stats ADD COLUMN %s %s" % (column, ddl))
            if backfill:
                # ALTER TABLE ... DEFAULT 0 会把老行直接填成 0 而不是 NULL，
                # 所以回填条件必须把默认值也算作"空"。
                conn.execute(
                    "UPDATE traffic_stats SET %s = %s "
                    "WHERE %s IS NULL OR %s = '' OR %s = 0"
                    % (column, backfill, column, column, column)
                )
        for ddl in _INDEXES:
            conn.execute(ddl)

    @property
    def schema_version(self) -> int:
        rows = self.query("SELECT v FROM meta WHERE k='schema_version'")
        try:
            return int(rows[0]["v"]) if rows else 0
        except (TypeError, ValueError):
            return 0

    # ------------------------------------------------------------------ 写入
    def insert_window(self, ts: str, window_epoch: int,
                      records: Sequence[Tuple[Any, ...]]) -> int:
        """写入一个聚合窗口。

        records: [(pid, proc_name, exe, proto, in_bytes, out_bytes,
                   in_pkts, out_pkts), ...]
        """
        if not records:
            return 0
        moment = datetime.fromtimestamp(window_epoch)
        day, hour = moment.strftime("%Y-%m-%d"), moment.strftime("%H")
        payload = [
            (ts, day, hour, int(window_epoch), pid, name or "unknown", exe, proto or "TCP",
             int(in_b), int(out_b), int(in_p), int(out_p))
            for (pid, name, exe, proto, in_b, out_b, in_p, out_p) in records
        ]
        conn = self.conn()
        with conn:
            conn.executemany(
                "INSERT INTO traffic_stats (ts, day, hour, window_epoch, pid, proc_name,"
                " exe, proto, in_bytes, out_bytes, in_pkts, out_pkts)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                payload,
            )
        return len(payload)

    # ------------------------------------------------------------------ 查询
    def query_by_date(self, date_str: str) -> List[Dict[str, Any]]:
        rows = self.query(
            "SELECT ts, pid, proc_name, exe, proto, in_bytes, out_bytes, in_pkts, out_pkts"
            " FROM traffic_stats WHERE day = ? ORDER BY ts ASC",
            (date_str,),
        )
        return [dict(r) for r in rows]

    def query_day_summary(self, date_str: str,
                          proto: Optional[str] = None) -> List[Dict[str, Any]]:
        """按进程聚合当天流量（历史查询饼图 + 明细表）。"""
        sql = ("SELECT proc_name, SUM(in_bytes) AS in_bytes, SUM(out_bytes) AS out_bytes,"
               " SUM(in_pkts) AS in_pkts, SUM(out_pkts) AS out_pkts,"
               " MAX(exe) AS exe"
               " FROM traffic_stats WHERE day = ?")
        params: List[Any] = [date_str]
        if proto:
            sql += " AND proto = ?"
            params.append(proto)
        sql += " GROUP BY proc_name ORDER BY (SUM(in_bytes)+SUM(out_bytes)) DESC"
        return [dict(r) for r in self.query(sql, params)]

    def query_proto_summary(self, date_str: str) -> List[Dict[str, Any]]:
        """按传输层协议聚合（TCP / UDP 占比）。"""
        rows = self.query(
            "SELECT proto, SUM(in_bytes) AS in_bytes, SUM(out_bytes) AS out_bytes"
            " FROM traffic_stats WHERE day = ? GROUP BY proto"
            " ORDER BY SUM(in_bytes)+SUM(out_bytes) DESC",
            (date_str,),
        )
        return [dict(r) for r in rows]

    def query_hourly_trend(self, date_str: str) -> List[Dict[str, Any]]:
        """按小时聚合当天流量（24 小时趋势折线图），缺失小时补 0。"""
        rows = self.query(
            "SELECT hour, SUM(in_bytes) AS in_bytes, SUM(out_bytes) AS out_bytes"
            " FROM traffic_stats WHERE day = ? GROUP BY hour ORDER BY hour ASC",
            (date_str,),
        )
        found = {r["hour"]: dict(r) for r in rows}
        return [found.get("%02d" % h, {"hour": "%02d" % h, "in_bytes": 0, "out_bytes": 0})
                for h in range(24)]

    def query_proc_hourly(self, date_str: str, proc_name: str) -> Dict[str, Any]:
        """单个进程当天的逐小时趋势（进程钻取）。

        返回 {'hours': [24 项], 'protocols': {proto: {in, out}}}
        """
        rows = self.query(
            "SELECT hour, proto, SUM(in_bytes) AS in_bytes, SUM(out_bytes) AS out_bytes"
            " FROM traffic_stats WHERE day = ? AND proc_name = ?"
            " GROUP BY hour, proto ORDER BY hour ASC",
            (date_str, proc_name),
        )
        hours = [{"hour": "%02d" % h, "in_bytes": 0, "out_bytes": 0} for h in range(24)]
        protocols: Dict[str, Dict[str, int]] = {}
        for row in rows:
            idx = int(row["hour"]) if row["hour"].isdigit() else 0
            hours[idx]["in_bytes"] += int(row["in_bytes"] or 0)
            hours[idx]["out_bytes"] += int(row["out_bytes"] or 0)
            bucket = protocols.setdefault(row["proto"] or "TCP", {"in_bytes": 0, "out_bytes": 0})
            bucket["in_bytes"] += int(row["in_bytes"] or 0)
            bucket["out_bytes"] += int(row["out_bytes"] or 0)
        return {"hours": hours, "protocols": protocols}

    def query_recent(self, seconds: int = 300) -> List[Dict[str, Any]]:
        """最近 N 秒的落库记录（调试/对照用）。"""
        cutoff = datetime.now() - timedelta(seconds=seconds)
        rows = self.query(
            "SELECT ts, pid, proc_name, proto, in_bytes, out_bytes"
            " FROM traffic_stats WHERE window_epoch >= ? ORDER BY ts ASC",
            (int(cutoff.timestamp()),),
        )
        return [dict(r) for r in rows]

    def all_dates(self, limit: int = 120) -> List[str]:
        rows = self.query(
            "SELECT DISTINCT day FROM traffic_stats ORDER BY day DESC LIMIT ?", (limit,))
        return [r["day"] for r in rows]

    def usage_by_proc(self, date_str: str) -> Dict[str, int]:
        """某天各进程累计用量（规则引擎重启后恢复当日配额用）。"""
        rows = self.query(
            "SELECT proc_name, SUM(in_bytes + out_bytes) AS used"
            " FROM traffic_stats WHERE day = ? GROUP BY proc_name",
            (date_str,),
        )
        return {r["proc_name"]: int(r["used"] or 0) for r in rows}

    # ------------------------------------------------------------------ 导出
    def export_csv(self, date_str: str) -> str:
        """导出某天明细为 CSV 文本（带 BOM，Excel 直接双击不乱码）。"""
        buf = io.StringIO()
        buf.write("\ufeff")            # utf-8-sig
        writer = csv.writer(buf)
        writer.writerow(["时间", "进程名", "可执行文件", "协议",
                         "下行字节", "上行字节", "下行包数", "上行包数"])
        for row in self.query_by_date(date_str):
            writer.writerow([row["ts"], row["proc_name"], row["exe"] or "",
                             row["proto"], row["in_bytes"], row["out_bytes"],
                             row["in_pkts"], row["out_pkts"]])
        return buf.getvalue()

    # ------------------------------------------------------------------ 维护
    def purge_old(self) -> int:
        """按保留天数清理历史明细，返回删除行数。"""
        if self.retention_days <= 0:
            return 0
        cutoff = (datetime.now() - timedelta(days=self.retention_days)).strftime("%Y-%m-%d")
        conn = self.conn()
        with conn:
            cur = conn.execute("DELETE FROM traffic_stats WHERE day < ?", (cutoff,))
            deleted = cur.rowcount or 0
        if deleted:
            try:
                conn.execute("PRAGMA optimize")
            except sqlite3.DatabaseError:
                pass
        return deleted

    def db_stats(self) -> Dict[str, Any]:
        try:
            size = os.path.getsize(self.db_path)
        except OSError:
            size = 0
        rows = self.query("SELECT COUNT(*) AS n, MIN(day) AS first, MAX(day) AS last"
                          " FROM traffic_stats")
        row = rows[0] if rows else None
        return {
            "path": self.db_path,
            "size_bytes": size,
            "rows": int(row["n"]) if row and row["n"] is not None else 0,
            "first_day": row["first"] if row else None,
            "last_day": row["last"] if row else None,
            "schema_version": self.schema_version,
            "retention_days": self.retention_days,
        }


class RuleStore(_Database):
    """规则与告警的持久化。

    改造前规则、告警、当日累计用量全部只存在内存里：服务一重启，
    规则没了、配额重置、告警记录清零。对一个"长期驻留监控"的软件来说
    这是致命的——用户配好的策略不该因为一次重启就失效。
    """

    def __init__(self, db_path: Optional[str] = None, config=None):
        cfg = (config or get_config()).storage
        super().__init__(db_path or cfg.db_path, busy_timeout_ms=cfg.busy_timeout_ms)
        conn = self.conn()
        with conn:
            conn.execute(_RULES_TABLE)
            conn.execute(_ALERTS_TABLE)

    # ---------- 规则 ----------
    def save_rule(self, proc_name: str, quota_mb: float, action: str,
                  exe: Optional[str] = None, enabled: bool = True) -> None:
        self.execute(
            "INSERT INTO rules(proc_name, quota_mb, action, enabled, exe, created_at)"
            " VALUES(?,?,?,?,?,?)"
            " ON CONFLICT(proc_name) DO UPDATE SET quota_mb=excluded.quota_mb,"
            " action=excluded.action, enabled=excluded.enabled, exe=excluded.exe",
            (proc_name, float(quota_mb), action, 1 if enabled else 0, exe,
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )

    def delete_rule(self, proc_name: str) -> None:
        self.execute("DELETE FROM rules WHERE proc_name = ?", (proc_name,))

    def load_rules(self) -> List[Dict[str, Any]]:
        rows = self.query(
            "SELECT proc_name, quota_mb, action, enabled, exe FROM rules"
            " ORDER BY created_at ASC")
        return [dict(r) for r in rows]

    # ---------- 告警 ----------
    def add_alert(self, ts: str, proc_name: str, message: str,
                  level: str = "warning", action: str = "alert") -> None:
        self.execute(
            "INSERT INTO alerts(ts, proc_name, message, level, action) VALUES(?,?,?,?,?)",
            (ts, proc_name, message, level, action),
        )

    def load_alerts(self, limit: int = 200) -> List[Dict[str, Any]]:
        rows = self.query(
            "SELECT id, ts, proc_name, message, level, action FROM alerts"
            " ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows][::-1]      # 统一按时间正序返回

    def clear_alerts(self, proc_name: Optional[str] = None) -> None:
        if proc_name:
            self.execute("DELETE FROM alerts WHERE proc_name = ?", (proc_name,))
        else:
            self.execute("DELETE FROM alerts")


if __name__ == "__main__":
    st = Storage()
    now = int(datetime.now().timestamp())
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.insert_window(ts, now, [
        (1234, "test.exe", "C:\\test.exe", "TCP", 1000, 500, 10, 5),
        (1234, "test.exe", "C:\\test.exe", "UDP", 200, 100, 2, 1),
    ])
    today = datetime.now().strftime("%Y-%m-%d")
    print("按进程汇总:", st.query_day_summary(today)[:3])
    print("按协议汇总:", st.query_proto_summary(today))
    print("24 小时趋势长度:", len(st.query_hourly_trend(today)))
    print("有数据日期:", st.all_dates())
    print("库统计:", st.db_stats())
