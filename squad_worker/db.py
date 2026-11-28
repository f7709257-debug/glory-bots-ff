"""Shared SQLite state store.

Used by both the control plane and every squad worker process. Every call opens a
short-lived connection with WAL + busy timeout so multiple processes can write
safely on a plain local disk or a mounted volume.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterable, List, Optional

from . import config

# A "match" stage is only meaningful while the owning worker is alive.  These
# names are shared by the control-plane API and the dashboard so a stale row
# can never be re-labelled as a live match.
MATCH_STAGES = frozenset({
    "IN_MATCH", "MATCH_FOUND", "MATCH_LIVE", "MATCH_IN_PROGRESS", "PLAYING",
})

# Stages that describe work-in-progress rather than a terminal outcome.  When
# no live worker owns the squad they are stale and must be rewritten to an
# explicit non-match stage.  TEAM_FAILED / PAUSED / REBUILD are deliberately
# NOT in this set: they are exact, user-visible terminal states.
STALE_ACTIVE_STAGES = frozenset({
    *MATCH_STAGES,
    "QUEUE", "QUEUEING", "MATCHMAKING", "MATCHMAKING_STARTED", "WAITING_MATCH",
    "FORM_TEAM", "INVITING", "READY",
})

# Structured log categories.  Category is *additive*: old log rows have NULL and
# old writers keep calling add_log(squad_id, level, message) unchanged; the
# category is inferred from the familiar bracketed message prefix.
LOG_CATEGORIES = ("team", "generate", "match", "gateway", "other")
LOG_CATEGORY_PREFIXES = {
    "TEAM": "team", "INVITE": "team", "ACCEPT": "team", "READY": "team",
    "START": "team", "REBUILD": "team",
    "GENERATE": "generate", "MSDK": "generate", "LOGIN": "generate",
    "MAJOR": "generate", "TOKEN": "generate",
    "MATCH": "match", "BR": "match", "CS": "match", "HOMER": "match",
    "CLAIM": "match", "RESULT": "match",
    "GW": "gateway", "GATEWAY": "gateway", "CONNECT": "gateway",
    "DISCONNECT": "gateway", "NETWORK": "gateway",
}
_LOG_PREFIX_RE = re.compile(r"^\[([A-Za-z0-9_]+)\]")


def infer_log_category(message: Any) -> str:
    """Map an existing bracketed log prefix to a monitoring category.

    Unknown or unprefixed messages stay in ``other`` so no existing log writer
    has to change and no event is silently dropped.
    """
    match = _LOG_PREFIX_RE.match(str(message or "").lstrip())
    if not match:
        return "other"
    return LOG_CATEGORY_PREFIXES.get(match.group(1).upper(), "other")


def normalize_log_category(category: Any) -> str:
    """Normalize a user-supplied category; ``all``/empty means no filtering."""
    text = str(category or "").strip().lower()
    return "" if text in ("", "all", "any") else text


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    quota_squads INTEGER NOT NULL DEFAULT 4,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS squads (
    id TEXT PRIMARY KEY,
    owner_id INTEGER,
    name TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT 'IND',
    clan_id TEXT NOT NULL DEFAULT '',
    mode_schedule TEXT NOT NULL DEFAULT '["BR","CS"]',
    team_size INTEGER NOT NULL DEFAULT 4,
    status TEXT NOT NULL DEFAULT 'idle',
    stage TEXT NOT NULL DEFAULT 'NEW_IDENTITY',
    next_mode TEXT NOT NULL DEFAULT 'BR',
    leader_uid TEXT,
    match_epoch INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    auth_uid TEXT PRIMARY KEY,
    squad_id TEXT NOT NULL,
    uid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    open_id TEXT NOT NULL DEFAULT '',
    account_id TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT 'IND',
    device_id TEXT NOT NULL DEFAULT '',
    device_profile TEXT NOT NULL DEFAULT '{}',
    homor_equipped INTEGER NOT NULL DEFAULT 0,
    clan_joined INTEGER NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT 'NEW',
    status TEXT NOT NULL DEFAULT 'idle',
    token_expires_at REAL NOT NULL DEFAULT 0,
    cached_at REAL NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_accounts_squad ON accounts(squad_id);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    squad_id TEXT NOT NULL,
    command TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    done INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_commands_squad ON commands(squad_id, done);

CREATE TABLE IF NOT EXISTS match_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    squad_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'BR',
    rank INTEGER,
    glory_before REAL NOT NULL DEFAULT 0,
    glory_after REAL NOT NULL DEFAULT 0,
    gained_glory REAL NOT NULL DEFAULT 0,
    rank_score REAL NOT NULL DEFAULT 0,
    rewards TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_squad ON match_results(squad_id, created_at);

CREATE TABLE IF NOT EXISTS guild_baselines (
    key TEXT PRIMARY KEY,
    glory REAL NOT NULL DEFAULT 0,
    rank_score REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    squad_id TEXT NOT NULL DEFAULT '',
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    created_at REAL NOT NULL,
    category TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_squad ON logs(squad_id, created_at);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS worker_status (
    squad_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL DEFAULT 0,
    heartbeat REAL NOT NULL DEFAULT 0,
    cpu_percent REAL NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT '',
    matches INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    updated_at REAL NOT NULL
);
"""


def _row_to_dict(row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
    return dict(row) if row is not None else None


class Database:
    """Thin, process-safe wrapper around SQLite."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or config.DB_PATH
        if self.path != ":memory:":
            import os
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(SCHEMA)
            # Backwards-compatible migration: databases created by earlier
            # releases simply gain a nullable category column.  Existing rows
            # keep NULL and are reported in the ``other`` bucket.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(logs)")}
            if "category" not in columns:
                conn.execute("ALTER TABLE logs ADD COLUMN category TEXT")

    # ---------------------------------------------------------------- generic
    def query(self, sql: str, params: Iterable[Any] = ()) -> List[Dict[str, Any]]:
        with self.connection() as conn:
            return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            return _row_to_dict(conn.execute(sql, tuple(params)).fetchone())

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self.connection() as conn:
            cur = conn.execute(sql, tuple(params))
            return int(cur.lastrowid or 0)

    def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        with self.connection() as conn:
            conn.executemany(sql, [tuple(s) for s in seq])

    # ------------------------------------------------------------------ users
    def get_user(self, user_id: int) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM users WHERE id=?", (user_id,))

    def get_user_by_name(self, username: str) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM users WHERE username=?", (username,))

    def add_user(self, username: str, password_hash: str, salt: str,
                 role: str = "operator", quota_squads: int = 4) -> int:
        return self.execute(
            "INSERT INTO users(username,password_hash,salt,role,quota_squads,created_at) "
            "VALUES(?,?,?,?,?,?)",
            (username, password_hash, salt, role, quota_squads, time.time()),
        )

    def list_users(self) -> List[Dict[str, Any]]:
        return self.query("SELECT id,username,role,quota_squads,enabled,created_at FROM users")

    # --------------------------------------------------------------- sessions
    def add_session(self, token: str, user_id: int, ttl: float) -> None:
        now = time.time()
        self.execute(
            "INSERT OR REPLACE INTO sessions(token,user_id,created_at,expires_at) VALUES(?,?,?,?)",
            (token, user_id, now, now + ttl),
        )

    def get_session(self, token: str) -> Optional[Dict[str, Any]]:
        row = self.one("SELECT * FROM sessions WHERE token=? AND expires_at>?", (token, time.time()))
        if row:
            user = self.get_user(row["user_id"])
            if user and user["enabled"]:
                row["user"] = user
                return row
        return None

    def delete_session(self, token: str) -> None:
        self.execute("DELETE FROM sessions WHERE token=?", (token,))

    # ----------------------------------------------------------------- squads
    def get_squad(self, squad_id: str) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM squads WHERE id=?", (squad_id,))

    def list_squads(self, owner_id: Optional[int] = None) -> List[Dict[str, Any]]:
        if owner_id is None:
            return self.query("SELECT * FROM squads ORDER BY created_at DESC")
        return self.query("SELECT * FROM squads WHERE owner_id=? ORDER BY created_at DESC", (owner_id,))

    def add_squad(self, squad_id: str, owner_id: int, region: str, clan_id: str,
                  name: str = "", schedule: Optional[List[str]] = None) -> None:
        now = time.time()
        self.execute(
            "INSERT INTO squads(id,owner_id,name,region,clan_id,mode_schedule,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (squad_id, owner_id, name or squad_id, region, clan_id,
             json.dumps(schedule or ["BR", "CS"]), now, now),
        )

    def update_squad(self, squad_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = time.time()
        sets = ",".join(f"{k}=?" for k in fields)
        self.execute(f"UPDATE squads SET {sets} WHERE id=?", (*fields.values(), squad_id))

    def delete_squad(self, squad_id: str) -> None:
        with self.connection() as conn:
            conn.execute("DELETE FROM accounts WHERE squad_id=?", (squad_id,))
            conn.execute("DELETE FROM commands WHERE squad_id=?", (squad_id,))
            conn.execute("DELETE FROM worker_status WHERE squad_id=?", (squad_id,))
            conn.execute("DELETE FROM squads WHERE id=?", (squad_id,))

    # --------------------------------------------------------------- accounts
    def get_account(self, auth_uid: str) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM accounts WHERE auth_uid=?", (auth_uid,))

    def list_accounts(self, squad_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if squad_id is None:
            return self.query("SELECT * FROM accounts")
        return self.query("SELECT * FROM accounts WHERE squad_id=?", (squad_id,))

    def upsert_account(self, auth_uid: str, squad_id: str, **fields: Any) -> None:
        existing = self.get_account(auth_uid)
        now = time.time()
        if existing:
            fields["updated_at"] = now
            sets = ",".join(f"{k}=?" for k in fields)
            self.execute(f"UPDATE accounts SET {sets} WHERE auth_uid=?", (*fields.values(), auth_uid))
        else:
            payload = {
                "auth_uid": auth_uid, "squad_id": squad_id,
                "created_at": now, "updated_at": now,
            }
            payload.update(fields)
            cols = ",".join(payload.keys())
            marks = ",".join("?" for _ in payload)
            self.execute(
                f"INSERT INTO accounts({cols}) VALUES({marks})", tuple(payload.values())
            )

    # --------------------------------------------------------------- commands
    def add_command(self, squad_id: str, command: str, payload: Optional[Dict[str, Any]] = None) -> int:
        return self.execute(
            "INSERT INTO commands(squad_id,command,payload,created_at) VALUES(?,?,?,?)",
            (squad_id, command, json.dumps(payload or {}), time.time()),
        )

    def pop_commands(self, squad_id: str) -> List[Dict[str, Any]]:
        rows = self.query(
            "SELECT * FROM commands WHERE squad_id=? AND done=0 ORDER BY id", (squad_id,)
        )
        for row in rows:
            self.execute("UPDATE commands SET done=1 WHERE id=?", (row["id"],))
        return rows

    # ------------------------------------------------------------------ logs
    @staticmethod
    def _category_clause(category: Any) -> tuple[str, list[str]]:
        """Return a SQL fragment + params for an optional category filter.

        Legacy rows with NULL/empty category are deliberately included in the
        ``other`` bucket so the migration never hides old events.
        """
        value = normalize_log_category(category)
        if not value:
            return "", []
        if value == "other":
            return " AND (category=? OR category IS NULL OR category='')", ["other"]
        return " AND category=?", [value]

    def add_log(self, squad_id: str, level: str, message: str,
                category: Optional[str] = None) -> None:
        """Append a log row; category is inferred from the message when omitted."""
        text = str(message)[:2000]
        if category:
            resolved = normalize_log_category(category)
        else:
            resolved = infer_log_category(text)
        if resolved not in LOG_CATEGORIES:
            resolved = "other"
        self.execute(
            "INSERT INTO logs(squad_id,level,message,created_at,category) VALUES(?,?,?,?,?)",
            (squad_id, level, text, time.time(), resolved),
        )

    def get_logs(self, squad_id: Optional[str] = None, limit: int = 200,
                 after_id: int = 0, category: Optional[str] = None) -> List[Dict[str, Any]]:
        clause, extra = self._category_clause(category)
        if squad_id:
            return self.query(
                f"SELECT * FROM logs WHERE id>? AND squad_id=?{clause} "
                "ORDER BY id DESC LIMIT ?",
                (after_id, squad_id, *extra, limit),
            )
        return self.query(
            f"SELECT * FROM logs WHERE id>?{clause} ORDER BY id DESC LIMIT ?",
            (after_id, *extra, limit),
        )

    def get_log_events(self, squad_id: str, after_id: int = 0, limit: int = 100,
                       category: Optional[str] = None) -> List[Dict[str, Any]]:
        """Ascending incremental events for polling/SSE cursors."""
        clause, extra = self._category_clause(category)
        return self.query(
            f"SELECT * FROM logs WHERE id>? AND squad_id=?{clause} "
            "ORDER BY id ASC LIMIT ?",
            (after_id, squad_id, *extra, limit),
        )

    def count_logs(self, squad_id: str, *, prefix: str = "",
                   category: Optional[str] = None) -> int:
        """Count persisted rows, optionally by message prefix and category."""
        clause, extra = self._category_clause(category)
        sql = f"SELECT COUNT(*) AS n FROM logs WHERE squad_id=?{clause}"
        params: list[Any] = [squad_id, *extra]
        if prefix:
            sql += " AND message LIKE ?"
            params.append(str(prefix) + "%")
        row = self.one(sql, params)
        return int(row["n"]) if row else 0

    def trim_logs(self, keep: int = 5000) -> None:
        self.execute(
            "DELETE FROM logs WHERE id < (SELECT MAX(id)-? FROM logs)", (keep,)
        )

    # --------------------------------------------------------------- results
    def add_match_result(self, squad_id: str, mode: str, **fields: Any) -> int:
        payload = {"squad_id": squad_id, "mode": mode, "created_at": time.time()}
        payload.update(fields)
        cols = ",".join(payload.keys())
        marks = ",".join("?" for _ in payload)
        return self.execute(f"INSERT INTO match_results({cols}) VALUES({marks})", tuple(payload.values()))

    def get_match_results(self, squad_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        if squad_id:
            return self.query(
                "SELECT * FROM match_results WHERE squad_id=? ORDER BY id DESC LIMIT ?",
                (squad_id, limit),
            )
        return self.query("SELECT * FROM match_results ORDER BY id DESC LIMIT ?", (limit,))

    # -------------------------------------------------------------- baselines
    def get_baseline(self, key: str) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM guild_baselines WHERE key=?", (key,))

    def set_baseline(self, key: str, glory: float, rank_score: float = 0) -> None:
        now = time.time()
        self.execute(
            "INSERT INTO guild_baselines(key,glory,rank_score,created_at,updated_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
            "glory=excluded.glory, rank_score=excluded.rank_score, updated_at=excluded.updated_at",
            (key, glory, rank_score, now, now),
        )

    # ----------------------------------------------------------------- status
    def upsert_worker_status(self, squad_id: str, **fields: Any) -> None:
        payload = {"squad_id": squad_id, "updated_at": time.time()}
        payload.update(fields)
        cols = ",".join(payload.keys())
        marks = ",".join("?" for _ in payload)
        updates = ",".join(f"{k}=excluded.{k}" for k in payload if k != "squad_id")
        self.execute(
            f"INSERT INTO worker_status({cols}) VALUES({marks}) "
            f"ON CONFLICT(squad_id) DO UPDATE SET {updates}", tuple(payload.values())
        )

    def get_worker_status(self, squad_id: str) -> Optional[Dict[str, Any]]:
        return self.one("SELECT * FROM worker_status WHERE squad_id=?", (squad_id,))

    def sanitize_stale_stage(
        self, squad_id: str, *, live: bool, fallback: Optional[str] = None
    ) -> Optional[str]:
        """Rewrite stale active stages when no live worker owns the squad.

        ``live`` is computed by the API from the *current* persisted stage plus
        worker liveness (fresh heartbeat/PID and the in-process supervisor).
        Terminal stages (TEAM_FAILED, PAUSED, REBUILD, ...) are left verbatim,
        and no error text is ever cleared here.  Returns the resulting stage,
        or ``None`` when the squad is gone.
        """
        squad = self.get_squad(squad_id)
        if squad is None:
            return None
        stage = str(squad.get("stage") or "NEW_IDENTITY").strip()
        if live or stage.upper() not in STALE_ACTIVE_STAGES:
            return stage
        if fallback is None:
            fallback = (
                "PAUSED"
                if str(squad.get("status") or "").lower() in ("paused", "error")
                else "IDLE"
            )
        fallback = str(fallback).strip().upper() or "IDLE"
        # update_squad only touches stage/updated_at; squads.error stays intact.
        self.update_squad(squad_id, stage=fallback)
        worker = self.get_worker_status(squad_id)
        if worker is not None:
            # Same for worker_status: only stage/pid/heartbeat change, error is
            # preserved so the operator still sees the real failure reason.
            self.upsert_worker_status(squad_id, stage=fallback, pid=0, heartbeat=0)
        return fallback

    def list_worker_status(self) -> List[Dict[str, Any]]:
        return self.query("SELECT * FROM worker_status")

    # --------------------------------------------------------------- settings
    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        self.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value))
        )
