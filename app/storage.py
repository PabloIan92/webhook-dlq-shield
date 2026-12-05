"""Durable SQLite event journal and retry state machine."""

import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class Storage:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    content_type TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                        ('pending_delivery','delivering','pending_retry','delivered','dead_letter')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    next_retry_at REAL,
                    lease_until REAL,
                    last_error TEXT,
                    UNIQUE(source, dedupe_key)
                );
                CREATE INDEX IF NOT EXISTS idx_events_retry ON events(status, next_retry_at);
                CREATE INDEX IF NOT EXISTS idx_events_lease ON events(status, lease_until);
                CREATE TABLE IF NOT EXISTS counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL DEFAULT 0
                );
                INSERT OR IGNORE INTO counters(name, value) VALUES ('deduplicated', 0);
            """)

    @staticmethod
    def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    def insert_event(self, source: str, dedupe_key: str, payload: bytes,
                     content_type: str) -> tuple[dict[str, Any], bool]:
        now = time.time()
        event_id = str(uuid.uuid4())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""INSERT INTO events
                    (id, source, dedupe_key, payload, content_type, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'pending_delivery', ?, ?)""",
                    (event_id, source, dedupe_key, payload, content_type, now, now))
                event = self._row(db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone())
                db.commit()
                return event, True
            except sqlite3.IntegrityError:
                event = self._row(db.execute(
                    "SELECT * FROM events WHERE source=? AND dedupe_key=?",
                    (source, dedupe_key)).fetchone())
                if event is None:
                    db.rollback()
                    raise
                db.execute("UPDATE counters SET value=value+1 WHERE name='deduplicated'")
                db.commit()
                return event, False

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            return self._row(db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone())

    def claim(self, event_id: str, lease_seconds: float, *, force: bool = False,
              reset_dead: bool = False) -> dict[str, Any] | None:
        now = time.time()
        allowed = "('pending_delivery','pending_retry','dead_letter')" if reset_dead else "('pending_delivery','pending_retry')"
        due_clause = "" if force else "AND (status='pending_delivery' OR next_retry_at<=?)"
        args: list[Any] = [now + lease_seconds, now, event_id]
        if not force:
            args.append(now)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(f"""UPDATE events SET status='delivering',
                lease_until=?, updated_at=?, attempts=CASE WHEN status='dead_letter' THEN 1 ELSE attempts+1 END,
                next_retry_at=NULL, last_error=NULL
                WHERE id=? AND status IN {allowed} {due_clause}""", args).rowcount
            row = self._row(db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()) if changed else None
            db.commit()
            return row

    def claim_due(self, lease_seconds: float) -> dict[str, Any] | None:
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT id FROM events WHERE
                status='pending_delivery' OR
                (status='pending_retry' AND next_retry_at<=?) OR
                (status='delivering' AND lease_until<=?)
                ORDER BY created_at LIMIT 1""", (now, now)).fetchone()
            if row is None:
                db.commit()
                return None
            db.execute("""UPDATE events SET status='delivering', attempts=attempts+1,
                lease_until=?, next_retry_at=NULL, updated_at=?, last_error=NULL WHERE id=?""",
                (now + lease_seconds, now, row["id"]))
            event = self._row(db.execute("SELECT * FROM events WHERE id=?", (row["id"],)).fetchone())
            db.commit()
            return event

    def complete(self, event_id: str, attempts: int, *, error: str | None,
                 max_retries: int, base_seconds: float, cap_seconds: float) -> str | None:
        now = time.time()
        if error is None:
            status, retry_at = "delivered", None
        elif attempts > max_retries:
            status, retry_at = "dead_letter", None
        else:
            status = "pending_retry"
            retry_at = now + min(cap_seconds, base_seconds * (2 ** min(attempts - 1, 30)))
        with self.connect() as db:
            changed = db.execute("""UPDATE events SET status=?, next_retry_at=?,
                lease_until=NULL, last_error=?, updated_at=?
                WHERE id=? AND status='delivering' AND attempts=?""",
                (status, retry_at, error[:1000] if error else None, now, event_id, attempts)).rowcount
        return status if changed else None

    def list_failed(self, limit: int, offset: int) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("""SELECT id, source, status, attempts, created_at,
                updated_at, next_retry_at, last_error FROM events
                WHERE status IN ('pending_retry','dead_letter')
                ORDER BY created_at DESC LIMIT ? OFFSET ?""", (limit, offset)).fetchall()
            return [dict(row) for row in rows]

    def replay_candidates(self, limit: int) -> list[str]:
        with self.connect() as db:
            return [row["id"] for row in db.execute("""SELECT id FROM events
                WHERE status='pending_retry' ORDER BY next_retry_at LIMIT ?""", (limit,))]

    def stats(self) -> dict[str, int]:
        with self.connect() as db:
            counts = {row["status"]: row["count"] for row in db.execute(
                "SELECT status, COUNT(*) AS count FROM events GROUP BY status")}
            deduplicated = db.execute("SELECT value FROM counters WHERE name='deduplicated'").fetchone()["value"]
        return {
            "received": sum(counts.values()),
            "delivered": counts.get("delivered", 0),
            "deduplicated": deduplicated,
            "pending_retry": counts.get("pending_retry", 0) + counts.get("pending_delivery", 0) + counts.get("delivering", 0),
            "dead_letter": counts.get("dead_letter", 0),
        }
