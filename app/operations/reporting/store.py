"""SQLite storage for the reporting module (its own file, AS4PUR_REPORT_DB_PATH, not as4pur.db).

Holds: tenant settings (token encrypted), daily NPA aggregates collected by the
background job, per-month report data, typed inputs, screenshots and the change log.
Raw Netskope rows are never stored; only the fields the report needs.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS daily_collect (
    day         TEXT PRIMARY KEY,          -- YYYY-MM-DD, local time
    status      TEXT NOT NULL,             -- ok | failed
    finished_at INTEGER NOT NULL,
    error       TEXT NOT NULL DEFAULT '',
    rows        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS daily_hits (
    day TEXT NOT NULL, policy TEXT NOT NULL, app TEXT NOT NULL, access_method TEXT NOT NULL,
    hits INTEGER NOT NULL, sessions INTEGER NOT NULL,
    PRIMARY KEY (day, policy, app, access_method)
);
CREATE TABLE IF NOT EXISTS daily_policy_users (
    day TEXT NOT NULL, policy TEXT NOT NULL, user TEXT NOT NULL, hits INTEGER NOT NULL,
    PRIMARY KEY (day, policy, user)
);
CREATE TABLE IF NOT EXISTS daily_device (
    day TEXT NOT NULL, user TEXT NOT NULL, hostname TEXT NOT NULL, hits INTEGER NOT NULL,
    PRIMARY KEY (day, user, hostname)
);
CREATE TABLE IF NOT EXISTS reports (
    month        TEXT PRIMARY KEY,         -- YYYY-MM
    status       TEXT NOT NULL,            -- empty | running | done | failed
    ref_option   TEXT NOT NULL DEFAULT 'A',
    ref_ts       INTEGER NOT NULL DEFAULT 0,
    collected_at INTEGER NOT NULL DEFAULT 0,
    collected_by TEXT NOT NULL DEFAULT '',
    progress     TEXT NOT NULL DEFAULT '',
    error        TEXT NOT NULL DEFAULT '',
    data_json    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS inputs (
    month TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (month, key)
);
CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,
    month       TEXT NOT NULL,
    slot        TEXT NOT NULL,
    filename    TEXT NOT NULL,
    mime        TEXT NOT NULL,
    path        TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS assets_slot ON assets(slot, month);
CREATE TABLE IF NOT EXISTS changes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    month       TEXT NOT NULL,
    day         TEXT NOT NULL,
    activity    TEXT NOT NULL,
    description TEXT NOT NULL,
    requestor   TEXT NOT NULL,
    before_asset TEXT NOT NULL DEFAULT '',
    after_asset  TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
"""


class ReportStore:
    def __init__(self, path: str, data_dir: str):
        self.path = path
        self.data_dir = data_dir
        self.asset_dir = os.path.join(data_dir, "assets")
        self.out_dir = os.path.join(data_dir, "generated")
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        os.makedirs(self.asset_dir, exist_ok=True)
        os.makedirs(self.out_dir, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # ---- settings ----------------------------------------------------------
    def get_settings(self) -> dict:
        with self._conn() as c:
            return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}

    def set_settings(self, **values) -> None:
        with self._lock, self._conn() as c:
            for k, v in values.items():
                if v is None:
                    c.execute("DELETE FROM settings WHERE key=?", (k,))
                else:
                    c.execute("INSERT INTO settings(key, value) VALUES (?,?) "
                              "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v)))

    # ---- daily aggregates --------------------------------------------------
    def save_day(self, day: str, hits: list[dict], policy_users: list[dict], devices: list[dict]) -> int:
        with self._lock, self._conn() as c:
            for t in ("daily_hits", "daily_policy_users", "daily_device"):
                c.execute(f"DELETE FROM {t} WHERE day=?", (day,))
            c.executemany("INSERT OR REPLACE INTO daily_hits VALUES (?,?,?,?,?,?)",
                          [(day, h["policy"], h["app"], h["access_method"], h["hits"], h["sessions"]) for h in hits])
            c.executemany("INSERT OR REPLACE INTO daily_policy_users VALUES (?,?,?,?)",
                          [(day, u["policy"], u["user"], u["hits"]) for u in policy_users])
            c.executemany("INSERT OR REPLACE INTO daily_device VALUES (?,?,?,?)",
                          [(day, d["user"], d["hostname"], d["hits"]) for d in devices])
            rows = len(hits) + len(policy_users) + len(devices)
            c.execute("INSERT OR REPLACE INTO daily_collect(day, status, finished_at, error, rows) VALUES (?,?,?,?,?)",
                      (day, "ok", int(time.time()), "", rows))
            return rows

    def mark_day_failed(self, day: str, error: str) -> None:
        with self._lock, self._conn() as c:
            row = c.execute("SELECT status FROM daily_collect WHERE day=?", (day,)).fetchone()
            if row and row["status"] == "ok":
                return  # keep the good data from an earlier run
            c.execute("INSERT OR REPLACE INTO daily_collect(day, status, finished_at, error, rows) VALUES (?,?,?,?,0)",
                      (day, "failed", int(time.time()), error[:300]))

    def collected_days(self, days: list[str]) -> dict[str, dict]:
        if not days:
            return {}
        q = ",".join("?" * len(days))
        with self._conn() as c:
            return {r["day"]: dict(r) for r in c.execute(f"SELECT * FROM daily_collect WHERE day IN ({q})", days)}

    def month_hits(self, days: list[str]) -> list[dict]:
        q = ",".join("?" * len(days))
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                f"SELECT policy, app, access_method, SUM(hits) AS hits, SUM(sessions) AS sessions "
                f"FROM daily_hits WHERE day IN ({q}) GROUP BY policy, app, access_method", days)]

    def month_policy_users(self, days: list[str]) -> dict[str, int]:
        q = ",".join("?" * len(days))
        with self._conn() as c:
            return {r["policy"]: r["n"] for r in c.execute(
                f"SELECT policy, COUNT(DISTINCT lower(user)) AS n FROM daily_policy_users "
                f"WHERE day IN ({q}) GROUP BY policy", days)}

    def device_activity(self, days: list[str]) -> dict[str, str]:
        """hostname (lower) -> last day with NPA/network activity in the given days."""
        q = ",".join("?" * len(days))
        with self._conn() as c:
            return {r["h"]: r["last"] for r in c.execute(
                f"SELECT lower(hostname) AS h, MAX(day) AS last FROM daily_device "
                f"WHERE day IN ({q}) AND hostname <> '' GROUP BY lower(hostname)", days)}

    def export_days(self, days: list[str]) -> dict:
        """Raw daily NPA aggregates for the given days (the data behind the chapter 3 session hits), for download."""
        q = ",".join("?" * len(days))
        with self._conn() as c:
            status = [dict(r) for r in c.execute(f"SELECT * FROM daily_collect WHERE day IN ({q}) ORDER BY day", days)]
            hits = [dict(r) for r in c.execute(
                f"SELECT day, policy, app, access_method, hits, sessions FROM daily_hits WHERE day IN ({q}) "
                f"ORDER BY day, policy, app", days)]
            users = [dict(r) for r in c.execute(
                f"SELECT day, policy, user, hits FROM daily_policy_users WHERE day IN ({q}) ORDER BY day, policy, user", days)]
        return {"days": status, "hits": hits, "policy_users": users}

    # ---- reports -----------------------------------------------------------
    def get_report(self, month: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM reports WHERE month=?", (month,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["data"] = json.loads(d["data_json"]) if d["data_json"] else None
        return d

    def list_reports(self) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT month, status, ref_option, ref_ts, collected_at, collected_by, error FROM reports ORDER BY month DESC")]

    def start_report(self, month: str, user: str, ref_option: str) -> bool:
        """Mark a month as running. False if a collection is already running for it."""
        with self._lock, self._conn() as c:
            r = c.execute("SELECT status FROM reports WHERE month=?", (month,)).fetchone()
            if r and r["status"] == "running":
                return False
            c.execute("INSERT INTO reports(month, status, ref_option, collected_by, progress, error) VALUES (?,?,?,?,?,'') "
                      "ON CONFLICT(month) DO UPDATE SET status=excluded.status, ref_option=excluded.ref_option, "
                      "collected_by=excluded.collected_by, progress=excluded.progress, error=''",
                      (month, "running", ref_option, user, "Starting"))
            return True

    def report_progress(self, month: str, text: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE reports SET progress=? WHERE month=?", (text[:200], month))

    def finish_report(self, month: str, data: dict, ref_ts: int) -> None:
        with self._lock, self._conn() as c:
            c.execute("UPDATE reports SET status='done', data_json=?, ref_ts=?, collected_at=?, progress='', error='' "
                      "WHERE month=?", (json.dumps(data, ensure_ascii=False), ref_ts, int(time.time()), month))

    def fail_report(self, month: str, error: str) -> None:
        with self._lock, self._conn() as c:
            # keep data from an earlier successful run, if any
            c.execute("UPDATE reports SET status=CASE WHEN data_json<>'' THEN 'done' ELSE 'failed' END, "
                      "error=?, progress='' WHERE month=?", (error[:500], month))

    def reset_stuck(self) -> None:
        """A restart kills running collections; don't leave them 'running' forever."""
        with self._lock, self._conn() as c:
            c.execute("UPDATE reports SET status=CASE WHEN data_json<>'' THEN 'done' ELSE 'failed' END, "
                      "error='Interrupted by a restart. Collect again.', progress='' WHERE status='running'")

    # ---- typed inputs ------------------------------------------------------
    def get_inputs(self, month: str) -> dict[str, str]:
        with self._conn() as c:
            return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM inputs WHERE month=?", (month,))}

    def latest_inputs_before(self, month: str) -> dict[str, str]:
        """Most recent earlier month's inputs (carried over as defaults)."""
        with self._conn() as c:
            r = c.execute("SELECT MAX(month) AS m FROM inputs WHERE month < ?", (month,)).fetchone()
        return self.get_inputs(r["m"]) if r and r["m"] else {}

    def set_inputs(self, month: str, values: dict[str, str]) -> None:
        with self._lock, self._conn() as c:
            for k, v in values.items():
                c.execute("INSERT INTO inputs(month, key, value) VALUES (?,?,?) "
                          "ON CONFLICT(month, key) DO UPDATE SET value=excluded.value", (month, k, v))

    def delete_input(self, month: str, key: str) -> None:
        with self._lock, self._conn() as c:
            c.execute("DELETE FROM inputs WHERE month=? AND key=?", (month, key))

    # ---- screenshots -------------------------------------------------------
    def add_asset(self, month: str, slot: str, filename: str, mime: str, data: bytes, user: str) -> str:
        aid = uuid.uuid4().hex
        ext = ".png" if mime == "image/png" else ".jpg"
        path = os.path.join(self.asset_dir, aid + ext)
        with open(path, "wb") as f:
            f.write(data)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO assets VALUES (?,?,?,?,?,?,?,?)",
                      (aid, month, slot, filename[:120], mime, path, user, int(time.time())))
        return aid

    def get_asset(self, aid: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        return dict(r) if r else None

    def slot_asset(self, month: str, slot: str) -> dict | None:
        """This month's screenshot for a slot, else the latest from an earlier month (carry-over)."""
        with self._conn() as c:
            r = c.execute("SELECT * FROM assets WHERE slot=? AND month<=? ORDER BY month DESC, uploaded_at DESC LIMIT 1",
                          (slot, month)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["carried"] = d["month"] != month
        return d

    def remove_slot(self, month: str, slot: str) -> None:
        """Remove this month's upload(s) for a slot (an earlier month's one shows again)."""
        with self._lock, self._conn() as c:
            rows = c.execute("SELECT id, path FROM assets WHERE slot=? AND month=?", (slot, month)).fetchall()
            c.execute("DELETE FROM assets WHERE slot=? AND month=?", (slot, month))
        for r in rows:
            try:
                os.remove(r["path"])
            except OSError:
                pass

    # ---- change log --------------------------------------------------------
    def list_changes(self, month: str) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM changes WHERE month=? ORDER BY day, id", (month,))]

    def add_change(self, month: str, row: dict, user: str) -> int:
        with self._lock, self._conn() as c:
            cur = c.execute(
                "INSERT INTO changes(month, day, activity, description, requestor, before_asset, after_asset, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (month, row["day"], row["activity"], row["description"], row["requestor"],
                 row.get("before_asset", ""), row.get("after_asset", ""), user, int(time.time())))
            return cur.lastrowid

    def delete_change(self, month: str, cid: int) -> dict | None:
        with self._lock, self._conn() as c:
            r = c.execute("SELECT * FROM changes WHERE id=? AND month=?", (cid, month)).fetchone()
            if not r:
                return None
            c.execute("DELETE FROM changes WHERE id=?", (cid,))
            for aid in (r["before_asset"], r["after_asset"]):
                if aid:
                    a = c.execute("SELECT path FROM assets WHERE id=?", (aid,)).fetchone()
                    c.execute("DELETE FROM assets WHERE id=?", (aid,))
                    if a:
                        try:
                            os.remove(a["path"])
                        except OSError:
                            pass
            return dict(r)
