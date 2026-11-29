"""MemForge 持久层：统一 artifacts 表 + 关键字搜索（FTS5 trigram 优先，LIKE 兜底）。"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tab TEXT NOT NULL,
  plugin TEXT NOT NULL,
  pid INTEGER,
  name TEXT,
  t TEXT,
  text TEXT NOT NULL,
  raw TEXT
);
CREATE INDEX IF NOT EXISTS ix_art_tab ON artifacts(tab);
CREATE INDEX IF NOT EXISTS ix_art_plugin ON artifacts(plugin);
CREATE INDEX IF NOT EXISTS ix_art_pid ON artifacts(pid);
CREATE INDEX IF NOT EXISTS ix_art_t ON artifacts(t);
CREATE TABLE IF NOT EXISTS jobs (
  plugin TEXT PRIMARY KEY,
  tab TEXT,
  label TEXT,
  status TEXT,
  rows INTEGER DEFAULT 0,
  started REAL,
  ended REAL,
  pct REAL DEFAULT 0,
  error TEXT
);
"""

PID_KEYS = ("PID", "Pid", "pid", "ProcessId", "Id")
NAME_KEYS = ("ImageFileName", "Name", "Process", "COMM", "File", "FileName",
             "ServiceName", "Key", "Module", "Driver", "Path", "Description", "Variable")
TIME_KEYS = ("CreateTime", "Created", "StartTime", "Time", "Timestamp",
             "LastWriteTime", "CreatedTime", "ExitTime", "Updated")

_NOISE = {"__children", "__siblings"}


def _walk(value, out):
    if isinstance(value, dict):
        for k, v in value.items():
            if k in _NOISE:
                continue
            _walk(v, out)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _walk(v, out)
    elif value is None:
        return
    elif isinstance(value, bool):
        out.append("True" if value else "False")
    else:
        out.append(str(value))


def flatten(value) -> str:
    out = []
    _walk(value, out)
    seen = set()
    parts = []
    for p in out:
        if p not in seen:
            seen.add(p)
            parts.append(p)
    return " ".join(parts)


def _first(row, keys):
    for k in keys:
        if k in row and row[k] not in (None, ""):
            return row[k]
    return None


def pick(row):
    pid = _first(row, PID_KEYS)
    try:
        pid = int(pid) if pid is not None else None
    except (TypeError, ValueError):
        pid = None
    name = _first(row, NAME_KEYS)
    t = _first(row, TIME_KEYS)
    return pid, (str(name)[:200] if name is not None else None), (str(t)[:64] if t is not None else None)


class Store:
    def __init__(self, db_path):
        self.path = db_path
        d = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(d, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA temp_store=MEMORY")
            self.conn.commit()
            self.fts = self._init_fts()

    def _init_fts(self) -> bool:
        try:
            self.conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS artifacts_fts USING fts5("
                "text, content='artifacts', content_rowid='id', tokenize='trigram')"
            )
            self.conn.execute(
                "CREATE TRIGGER IF NOT EXISTS art_ai AFTER INSERT ON artifacts BEGIN "
                "INSERT INTO artifacts_fts(rowid, text) VALUES (new.id, new.text); END"
            )
            self.conn.execute(
                "CREATE TRIGGER IF NOT EXISTS art_ad AFTER DELETE ON artifacts BEGIN "
                "INSERT INTO artifacts_fts(artifacts_fts, rowid, text) VALUES('delete', old.id, old.text); END"
            )
            self.conn.commit()
            return True
        except sqlite3.DatabaseError:
            return False

    def set_meta(self, k, v):
        with self.lock:
            self.conn.execute("INSERT INTO meta(k, v) VALUES(?, ?) "
                              "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                              (k, v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)))
            self.conn.commit()

    def get_meta(self, k, default=None):
        with self.lock:
            row = self.conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["v"])
        except (TypeError, ValueError):
            return row["v"]

    def reset_jobs(self) -> int:
        """换后端（Vol3 → Vol2）时清空任务表，避免旧状态干扰。"""
        with self.lock:
            cur = self.conn.execute("DELETE FROM jobs")
            self.conn.commit()
            return cur.rowcount

    def reset_running(self) -> int:
        """进程重启后，库里的 running 一定是僵尸任务（原进程已死），标记为 aborted。"""
        with self.lock:
            cur = self.conn.execute(
                "UPDATE jobs SET status='aborted', error='进程重启，任务已中断' "
                "WHERE status='running'")
            self.conn.commit()
            return cur.rowcount

    def job_start(self, plugin, tab, label=""):
        with self.lock:
            self.conn.execute(
                "INSERT INTO jobs(plugin, tab, label, status, started, pct, rows) VALUES(?,?,?,?,?,0,0) "
                "ON CONFLICT(plugin) DO UPDATE SET status='running', started=excluded.started, "
                "pct=0, rows=0, error=NULL, tab=excluded.tab, label=excluded.label",
                (plugin, tab, label, "running", time.time()))
            self.conn.commit()

    def job_progress(self, plugin, pct, rows=None):
        _p = getattr(self, "_last_prog", None)
        if _p is None:
            _p = self._last_prog = {}
        now = time.time()
        prev = _p.get(plugin, (0.0, -1.0))
        if rows is None and now - prev[0] < 1.0 and abs(float(pct) - prev[1]) < 2.0:
            return
        _p[plugin] = (now, float(pct))
        with self.lock:
            if rows is None:
                self.conn.execute("UPDATE jobs SET pct=? WHERE plugin=?", (float(pct), plugin))
            else:
                self.conn.execute("UPDATE jobs SET pct=?, rows=? WHERE plugin=?", (float(pct), rows, plugin))
            self.conn.commit()

    def job_end(self, plugin, status="done", rows=None, error=None, tab="", label=""):
        with self.lock:
            self.conn.execute(
                "INSERT INTO jobs(plugin, tab, label, status, started, ended, pct, rows, error) "
                "VALUES(?,?,?,?,?,?,100,?,?) "
                "ON CONFLICT(plugin) DO UPDATE SET status=excluded.status, ended=excluded.ended, "
                "pct=100, rows=COALESCE(excluded.rows, jobs.rows), error=excluded.error",
                (plugin, tab, label, status, time.time(), time.time(),
                 rows, error))
            self.conn.commit()

    def job_get(self, plugin):
        with self.lock:
            row = self.conn.execute("SELECT * FROM jobs WHERE plugin=?", (plugin,)).fetchone()
        return dict(row) if row else None

    def jobs(self):
        with self.lock:
            rows = self.conn.execute("SELECT * FROM jobs ORDER BY tab, plugin").fetchall()
        return [dict(r) for r in rows]

    def insert_rows(self, tab, plugin, rows):
        if not rows:
            return 0
        batch = []
        for r in rows:
            pid, name, t = pick(r)
            batch.append((tab, plugin, pid, name, t, flatten(r),
                          json.dumps(r, ensure_ascii=False, default=str)))
        with self.lock:
            self.conn.executemany(
                "INSERT INTO artifacts(tab, plugin, pid, name, t, text, raw) VALUES(?,?,?,?,?,?,?)", batch)
            self.conn.commit()
        return len(batch)

    def replace_plugin_rows(self, tab, plugin, rows):
        with self.lock:
            self.conn.execute("DELETE FROM artifacts WHERE plugin=?", (plugin,))
            self.conn.commit()
        return self.insert_rows(tab, plugin, rows)

    def count(self, tab=None, plugin=None):
        q = "SELECT COUNT(*) AS n FROM artifacts WHERE 1=1"
        args = []
        if tab:
            q += " AND tab=?"
            args.append(tab)
        if plugin:
            q += " AND plugin=?"
            args.append(plugin)
        with self.lock:
            return self.conn.execute(q, args).fetchone()["n"]

    def tabs_summary(self):
        with self.lock:
            rows = self.conn.execute(
                "SELECT tab, COUNT(*) AS n FROM artifacts GROUP BY tab").fetchall()
        return [dict(r) for r in rows]

    def rows(self, tab, plugin, page, size, q, sort, desc):
        where = ["1=1"]
        args = []
        if tab:
            where.append("tab=?")
            args.append(tab)
        if plugin:
            where.append("plugin=?")
            args.append(plugin)
        kw = (q or "").strip()
        if kw:
            where.append("text LIKE ?")
            args.append("%" + kw + "%")
        w = " AND ".join(where)
        sort_col = {"pid": "pid", "name": "name", "t": "t", "id": "id"}.get((sort or "id"), "id")
        order = "ORDER BY %s %s" % (sort_col, "DESC" if desc else "ASC")
        with self.lock:
            total = self.conn.execute("SELECT COUNT(*) AS n FROM artifacts WHERE " + w, args).fetchone()["n"]
            data = self.conn.execute(
                "SELECT id, tab, plugin, pid, name, t, raw FROM artifacts WHERE " + w + " " + order +
                " LIMIT ? OFFSET ?", args + [size, page * size]).fetchall()
        return [dict(r) for r in data], total

    def search(self, kw, limit=300, tabs=None):
        kw = (kw or "").strip()
        if not kw:
            return []
        where, args = [], []
        if tabs:
            where.append("a.tab IN (" + ",".join("?" * len(tabs)) + ")")
            args.extend(tabs)
        if self.fts and len(kw) >= 3:
            try:
                match = '"' + kw.replace('"', '""') + '"'
                sql = ("SELECT a.id, a.tab, a.plugin, a.pid, a.name, a.t, a.raw, a.text "
                       "FROM artifacts_fts f JOIN artifacts a ON a.id=f.rowid WHERE f.text MATCH ?")
                if where:
                    sql += " AND " + " AND ".join(where)
                with self.lock:
                    rows = self.conn.execute(sql + " LIMIT ?", [match] + args + [limit]).fetchall()
                return [dict(r) for r in rows]
            except sqlite3.DatabaseError:
                pass
        sql = ("SELECT a.id, a.tab, a.plugin, a.pid, a.name, a.t, a.raw, a.text "
               "FROM artifacts a WHERE a.text LIKE ?")
        if where:
            sql += " AND " + " AND ".join(where)
        with self.lock:
            rows = self.conn.execute(sql + " LIMIT ?", ["%" + kw + "%"] + args + [limit]).fetchall()
        return [dict(r) for r in rows]

    def get_raw(self, rid):
        with self.lock:
            r = self.conn.execute("SELECT raw FROM artifacts WHERE id=?", (rid,)).fetchone()
        if not r:
            return None
        try:
            return json.loads(r["raw"])
        except (TypeError, ValueError):
            return {"raw": r["raw"]}

    def close(self):
        with self.lock:
            self.conn.close()
