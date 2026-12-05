"""Approval inbox, shared by every Veil process (dashboard and MCP servers) via SQLite.

Only what the model asked for is stored: tool name and the *tokenized* arguments.
The real values needed to run the action never leave the gateway process that
owns the session; that process executes the action once the decision lands here.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id           TEXT PRIMARY KEY,
    session_id   TEXT NOT NULL,
    role         TEXT NOT NULL,
    tool         TEXT NOT NULL,
    args         TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')),
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL,
    decided_at   REAL,
    decided_by   TEXT,
    reason       TEXT
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS approvals_session ON approvals(session_id);
"""


class ApprovalError(Exception):
    """The approval does not exist, or is no longer pending."""


class Store:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, timeout=10, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    def ping(self) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1").fetchone()[0] == 1

    @staticmethod
    def _row(r: sqlite3.Row | None) -> dict | None:
        if r is None:
            return None
        d = dict(r)
        d["args"] = json.loads(d["args"])
        return d

    def create(self, session_id: str, role: str, tool: str, args: dict, requested_by: str, ttl: int) -> dict:
        now = time.time()
        aid = f"apr-{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._db.execute(
                "INSERT INTO approvals (id, session_id, role, tool, args, requested_by, status, created_at, expires_at)"
                " VALUES (?,?,?,?,?,?, 'pending', ?, ?)",
                (aid, session_id, role, tool, json.dumps(args), requested_by, now, now + ttl))
        return self.get(aid)

    def get(self, approval_id: str) -> dict | None:
        self.expire()
        with self._lock:
            return self._row(self._db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone())

    def list(self, status: str | None = "pending", session_id: str | None = None, limit: int = 200) -> list[dict]:
        self.expire()
        q, p = "SELECT * FROM approvals WHERE 1=1", []
        if status:
            q += " AND status=?"; p.append(status)
        if session_id:
            q += " AND session_id=?"; p.append(session_id)
        q += " ORDER BY created_at DESC LIMIT ?"; p.append(limit)
        with self._lock:
            return [self._row(r) for r in self._db.execute(q, p).fetchall()]

    def decide(self, approval_id: str, approved: bool, by: str, reason: str = "") -> dict:
        """Atomically move a pending approval to approved/denied. Exactly one decision can win."""
        self.expire()
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET status=?, decided_at=?, decided_by=?, reason=? WHERE id=? AND status='pending'",
                ("approved" if approved else "denied", time.time(), by, reason, approval_id))
        if cur.rowcount != 1:
            row = self.get(approval_id)
            raise ApprovalError(f"approval {approval_id} " + (f"is already {row['status']}" if row else "does not exist"))
        return self.get(approval_id)

    def expire(self) -> None:
        """Fail closed: nothing waits for a human forever."""
        with self._lock:
            self._db.execute("UPDATE approvals SET status='expired', decided_at=?, decided_by='veil:ttl' "
                             "WHERE status='pending' AND expires_at < ?", (time.time(), time.time()))


_shared: Store | None = None


def get_store() -> Store:
    """The process-wide store backed by the configured data directory."""
    global _shared
    if _shared is None:
        from .config import get_settings
        _shared = Store(get_settings().db_path)
    return _shared
