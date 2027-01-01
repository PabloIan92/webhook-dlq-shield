"""Durable SQLite event journal, retry state machine, and structured trace store."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import sqlite3
import time
from typing import Any, Iterator
import uuid


VALID_EVENT_STATUSES = (
    "pending_delivery",
    "delivering",
    "pending_retry",
    "delivered",
    "dead_letter",
    "rejected_validation",
)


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
                        ('pending_delivery','delivering','pending_retry','delivered','dead_letter','rejected_validation')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    next_retry_at REAL,
                    lease_until REAL,
                    last_error TEXT,
                    validation_errors TEXT,
                    UNIQUE(source, dedupe_key)
                );
                CREATE INDEX IF NOT EXISTS idx_events_retry ON events(status, next_retry_at);
                CREATE INDEX IF NOT EXISTS idx_events_lease ON events(status, lease_until);
                CREATE TABLE IF NOT EXISTS counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL DEFAULT 0
                );
                INSERT OR IGNORE INTO counters(name, value) VALUES ('deduplicated', 0);

                CREATE TABLE IF NOT EXISTS traces (
                    trace_id TEXT PRIMARY KEY,
                    event_id TEXT,
                    idempotency_key TEXT NOT NULL,
                    source TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    status TEXT NOT NULL,
                    validation_errors TEXT,
                    latency_ms REAL NOT NULL,
                    attempt INTEGER NOT NULL DEFAULT 0,
                    http_status INTEGER,
                    error TEXT,
                    headers_redacted TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_traces_event ON traces(event_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_traces_source ON traces(source, created_at);
                CREATE INDEX IF NOT EXISTS idx_traces_status ON traces(status, created_at);
                CREATE INDEX IF NOT EXISTS idx_traces_idem ON traces(idempotency_key, created_at);

                CREATE TABLE IF NOT EXISTS idempotency_conflicts (
                    source TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    conflict_count INTEGER NOT NULL DEFAULT 1,
                    first_seen_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    PRIMARY KEY (source, dedupe_key)
                );
            """)
            self._migrate_events_table_if_needed(db)

    @staticmethod
    def _migrate_events_table_if_needed(db: sqlite3.Connection) -> None:
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='events'"
        ).fetchone()
        if not row or not row["sql"]:
            return
        ddl = row["sql"]
        if "rejected_validation" in ddl and "validation_errors" in ddl:
            return
        cols = {r["name"] for r in db.execute("PRAGMA table_info(events)").fetchall()}
        has_val_col = "validation_errors" in cols
        val_select = "validation_errors" if has_val_col else "NULL"
        db.executescript(f"""
            BEGIN IMMEDIATE;
            CREATE TABLE events_migrated (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                dedupe_key TEXT NOT NULL,
                payload BLOB NOT NULL,
                content_type TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN
                    ('pending_delivery','delivering','pending_retry','delivered','dead_letter','rejected_validation')),
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                next_retry_at REAL,
                lease_until REAL,
                last_error TEXT,
                validation_errors TEXT,
                UNIQUE(source, dedupe_key)
            );
            INSERT INTO events_migrated
                (id, source, dedupe_key, payload, content_type, status, attempts,
                 created_at, updated_at, next_retry_at, lease_until, last_error, validation_errors)
            SELECT id, source, dedupe_key, payload, content_type, status, attempts,
                   created_at, updated_at, next_retry_at, lease_until, last_error, {val_select}
            FROM events;
            DROP TABLE events;
            ALTER TABLE events_migrated RENAME TO events;
            CREATE INDEX IF NOT EXISTS idx_events_retry ON events(status, next_retry_at);
            CREATE INDEX IF NOT EXISTS idx_events_lease ON events(status, lease_until);
            COMMIT;
        """)

    @staticmethod
    def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    @staticmethod
    def _decode_json_field(raw: str | None, default: Any) -> Any:
        if not raw:
            return default
        try:
            return json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        except (json.JSONDecodeError, ValueError):
            return default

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

    def insert_rejected_event(self, source: str, dedupe_key: str, payload: bytes,
                              content_type: str, validation_errors: list[dict[str, Any]],
                              last_error: str | None) -> tuple[dict[str, Any], bool]:
        """Idempotently persist a validation-rejected event in DLQ without forwarding."""
        now = time.time()
        event_id = str(uuid.uuid4())
        errors_json = json.dumps(validation_errors, ensure_ascii=False)
        err_text = (last_error or "")[:1000] or None
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""INSERT INTO events
                    (id, source, dedupe_key, payload, content_type, status, attempts,
                     created_at, updated_at, last_error, validation_errors)
                    VALUES (?, ?, ?, ?, ?, 'rejected_validation', 0, ?, ?, ?, ?)""",
                    (event_id, source, dedupe_key, payload, content_type, now, now,
                     err_text, errors_json))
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
              reset_dead: bool = False, allow_rejected: bool = False) -> dict[str, Any] | None:
        now = time.time()
        statuses = ["pending_delivery", "pending_retry"]
        if reset_dead:
            statuses.append("dead_letter")
        if allow_rejected:
            statuses.append("rejected_validation")
        allowed = "(" + ",".join(f"'{s}'" for s in statuses) + ")"
        due_clause = "" if force else "AND (status='pending_delivery' OR next_retry_at<=?)"
        args: list[Any] = [now + lease_seconds, now, event_id]
        if not force:
            args.append(now)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(f"""UPDATE events SET status='delivering',
                lease_until=?, updated_at=?,
                attempts=CASE WHEN status IN ('dead_letter','rejected_validation') THEN 1 ELSE attempts+1 END,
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
                 max_retries: int, base_seconds: float, cap_seconds: float,
                 jitter_ratio: float = 0.0) -> str | None:
        now = time.time()
        if error is None:
            status, retry_at = "delivered", None
        elif attempts > max_retries:
            status, retry_at = "dead_letter", None
        else:
            status = "pending_retry"
            base_delay = min(cap_seconds, base_seconds * (2 ** min(attempts - 1, 30)))
            if jitter_ratio > 0.0:
                factor = 1.0 + random.uniform(-jitter_ratio, jitter_ratio)
                delay = max(0.05, min(cap_seconds, base_delay * factor))
            else:
                delay = base_delay
            retry_at = now + delay
        with self.connect() as db:
            changed = db.execute("""UPDATE events SET status=?, next_retry_at=?,
                lease_until=NULL, last_error=?, updated_at=?
                WHERE id=? AND status='delivering' AND attempts=?""",
                (status, retry_at, error[:1000] if error else None, now, event_id, attempts)).rowcount
        return status if changed else None

    def list_failed(self, limit: int, offset: int, *,
                    status: str | None = None) -> list[dict[str, Any]]:
        target_statuses = ("pending_retry", "dead_letter", "rejected_validation")
        with self.connect() as db:
            if status is not None:
                rows = db.execute("""SELECT id, source, dedupe_key, status, attempts, created_at,
                    updated_at, next_retry_at, last_error, validation_errors FROM events
                    WHERE status=?
                    ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?""",
                    (status, limit, offset)).fetchall()
            else:
                placeholders = ",".join("?" for _ in target_statuses)
                rows = db.execute(f"""SELECT id, source, dedupe_key, status, attempts, created_at,
                    updated_at, next_retry_at, last_error, validation_errors FROM events
                    WHERE status IN ({placeholders})
                    ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?""",
                    (*target_statuses, limit, offset)).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["idempotency_key"] = item.pop("dedupe_key")
            item["failure_category"] = (
                "rejected_validation" if item["status"] == "rejected_validation" else "failed_delivery"
            )
            item["validation_errors"] = self._decode_json_field(item.get("validation_errors"), [])
            items.append(item)
        return items

    def replay_candidates(self, limit: int) -> list[str]:
        with self.connect() as db:
            return [row["id"] for row in db.execute("""SELECT id FROM events
                WHERE status='pending_retry' ORDER BY next_retry_at LIMIT ?""", (limit,))]

    def stats(self, *, include_validation: bool = False, include_by_source: bool = False,
              include_reconciliation: bool = False) -> dict[str, Any]:
        with self.connect() as db:
            # Explicit read transaction so events, counters, traces, and by_source
            # all read from one consistent SQLite WAL snapshot.
            db.execute("BEGIN")
            try:
                counts = {row["status"]: row["count"] for row in db.execute(
                    "SELECT status, COUNT(*) AS count FROM events GROUP BY status")}
                deduplicated = db.execute("SELECT value FROM counters WHERE name='deduplicated'").fetchone()["value"]
                trace_count = db.execute("SELECT COUNT(*) AS c FROM traces").fetchone()["c"] if include_validation else 0
                by_source_rows = (
                    list(db.execute("SELECT source, status, COUNT(*) AS count FROM events GROUP BY source, status"))
                    if include_by_source
                    else []
                )
            finally:
                db.commit()

            delivered = counts.get("delivered", 0)
            pending_retry = (
                counts.get("pending_retry", 0)
                + counts.get("pending_delivery", 0)
                + counts.get("delivering", 0)
            )
            dead_letter = counts.get("dead_letter", 0)
            rejected_validation = counts.get("rejected_validation", 0)
            accepted_total = delivered + pending_retry + dead_letter
            total_events = sum(counts.values())
            unmatched_delta = total_events - (accepted_total + rejected_validation)

            result = {
                "received": accepted_total,
                "delivered": delivered,
                "deduplicated": deduplicated,
                "pending_retry": pending_retry,
                "dead_letter": dead_letter,
            }
            if include_by_source:
                by_source: dict[str, dict[str, int]] = {}
                for row in by_source_rows:
                    source = row["source"]
                    status = row["status"]
                    count = row["count"]
                    bucket = by_source.setdefault(
                        source,
                        {"received": 0, "delivered": 0, "pending_retry": 0, "dead_letter": 0, "rejected_validation": 0},
                    )
                    if status in ("pending_delivery", "delivering", "pending_retry", "delivered", "dead_letter"):
                        bucket["received"] += count
                    if status in ("pending_delivery", "delivering", "pending_retry"):
                        bucket["pending_retry"] += count
                    elif status in ("delivered", "dead_letter", "rejected_validation"):
                        bucket[status] += count
                result["by_source"] = by_source
            if include_validation:
                result["rejected_validation"] = rejected_validation
                result["total_traces"] = trace_count
            if include_reconciliation:
                result["reconciliation"] = {
                    "received": accepted_total,
                    "accounted": accepted_total,
                    "total_events": total_events,
                    "unmatched_delta": unmatched_delta,
                    "delivered": delivered,
                    "pending_retry": pending_retry,
                    "dead_letter": dead_letter,
                    "rejected_validation": rejected_validation,
                    "balanced": unmatched_delta == 0,
                }
        return result

    MAX_RECONCILE_WINDOW_SECONDS = 7 * 86400.0

    @staticmethod
    def _reconcile_window_hash(
        since_f: float, until_f: float, edge_slack_f: float, source: str | None
    ) -> str:
        raw = f"{since_f:.6f}|{until_f:.6f}|{edge_slack_f:.6f}|{source or ''}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]

    @staticmethod
    def _parse_reconcile_cursor(cursor: str, expected_window_hash: str) -> tuple[float, int]:
        parts = cursor.split(":")
        if len(parts) != 3:
            raise ValueError("Invalid cursor format; expected '<created_at>:<rowid>:<window_hash>'")
        ts = float(parts[0])
        rid = int(parts[1])
        win_hash = parts[2]
        if ts < 0 or rid < 0:
            raise ValueError("Invalid negative cursor values")
        if win_hash != expected_window_hash:
            raise ValueError(
                "Cursor window hash mismatch: reuse the exact 'since', 'until', 'edge_slack_seconds', and 'source' from page 1"
            )
        return ts, rid

    def reconcile_id_sets(
        self,
        *,
        since: float,
        until: float,
        edge_slack_seconds: float = 7200.0,
        source: str | None = None,
        limit: int = 5000,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Return bounded ID sets (intake vs delivered vs unprocessed) for a capped time window with edge slack and window-bound keyset pagination."""
        since_f = float(since)
        until_f = float(until)
        edge_slack_f = max(0.0, float(edge_slack_seconds))
        if until_f < since_f:
            raise ValueError("'until' must be greater than or equal to 'since'")
        if (until_f - since_f) > self.MAX_RECONCILE_WINDOW_SECONDS:
            raise ValueError(
                f"Window span exceeds maximum allowed {int(self.MAX_RECONCILE_WINDOW_SECONDS)} seconds (7 days)"
            )
        window_hash = self._reconcile_window_hash(since_f, until_f, edge_slack_f, source)
        cursor_tuple = self._parse_reconcile_cursor(cursor, window_hash) if cursor else None

        effective_until = until_f - edge_slack_f
        bounded_limit = max(1, min(int(limit), 5000))
        if effective_until < since_f:
            return {
                "window": {
                    "since": since_f,
                    "until": until_f,
                    "effective_until": effective_until,
                    "edge_slack_seconds": float(edge_slack_seconds),
                    "max_window_seconds": int(self.MAX_RECONCILE_WINDOW_SECONDS),
                    "source": source,
                },
                "intake_ids": [],
                "delivered_ids": [],
                "unprocessed_ids": [],
                "counts": {"intake": 0, "delivered": 0, "unprocessed": 0},
                "truncated": False,
                "next_cursor": None,
            }

        clauses = ["status != 'rejected_validation'", "created_at >= ?", "created_at <= ?"]
        params: list[Any] = [since_f, effective_until]
        if source is not None:
            clauses.append("source = ?")
            params.append(source)
        if cursor_tuple is not None:
            clauses.append("(created_at > ? OR (created_at = ? AND rowid > ?))")
            params.extend([cursor_tuple[0], cursor_tuple[0], cursor_tuple[1]])
        where_sql = " AND ".join(clauses)

        with self.connect() as db:
            db.execute("BEGIN")
            try:
                rows = list(
                    db.execute(
                        f"SELECT rowid, id, dedupe_key, status, created_at FROM events WHERE {where_sql} "
                        "ORDER BY created_at ASC, rowid ASC LIMIT ?",
                        (*params, bounded_limit + 1),
                    )
                )
            finally:
                db.commit()

        truncated = len(rows) > bounded_limit
        rows = rows[:bounded_limit]
        next_cursor = (
            f"{rows[-1]['created_at']}:{rows[-1]['rowid']}:{window_hash}"
            if (truncated and rows)
            else None
        )
        intake_ids = [r["dedupe_key"] for r in rows]
        delivered_ids = [r["dedupe_key"] for r in rows if r["status"] == "delivered"]
        delivered_set = set(delivered_ids)
        unprocessed_ids = [k for k in intake_ids if k not in delivered_set]
        return {
            "window": {
                "since": since_f,
                "until": until_f,
                "effective_until": effective_until,
                "edge_slack_seconds": float(edge_slack_seconds),
                "max_window_seconds": int(self.MAX_RECONCILE_WINDOW_SECONDS),
                "source": source,
            },
            "intake_ids": intake_ids,
            "delivered_ids": delivered_ids,
            "unprocessed_ids": unprocessed_ids,
            "counts": {
                "intake": len(intake_ids),
                "delivered": len(delivered_ids),
                "unprocessed": len(unprocessed_ids),
            },
            "truncated": truncated,
            "next_cursor": next_cursor,
        }

    def record_trace(
        self,
        *,
        event_id: str | None,
        idempotency_key: str,
        source: str,
        stage: str,
        status: str,
        latency_ms: float,
        attempt: int = 0,
        http_status: int | None = None,
        validation_errors: list[dict[str, Any]] | None = None,
        error: str | None = None,
        headers_redacted: dict[str, str] | None = None,
        trace_id: str | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Persist a LangSmith-style structured execution trace."""
        tid = trace_id or str(uuid.uuid4())
        ts = created_at or datetime.now(timezone.utc).isoformat()
        val_json = json.dumps(validation_errors or [], ensure_ascii=False)
        hdr_json = json.dumps(headers_redacted or {}, ensure_ascii=False)
        lat = round(max(0.0, float(latency_ms)), 3)
        err_text = (error or "")[:1000] or None
        with self.connect() as db:
            db.execute("""INSERT INTO traces
                (trace_id, event_id, idempotency_key, source, stage, status,
                 validation_errors, latency_ms, attempt, http_status, error,
                 headers_redacted, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (tid, event_id, idempotency_key, source, stage, status,
                 val_json, lat, int(attempt), http_status, err_text, hdr_json, ts))
        return {
            "trace_id": tid,
            "event_id": event_id,
            "idempotency_key": idempotency_key,
            "source": source,
            "stage": stage,
            "status": status,
            "validation_errors": validation_errors or [],
            "latency_ms": lat,
            "attempt": int(attempt),
            "http_status": http_status,
            "error": err_text,
            "headers_redacted": headers_redacted or {},
            "created_at": ts,
        }

    def _format_trace_row(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["validation_errors"] = self._decode_json_field(item.get("validation_errors"), [])
        item["headers_redacted"] = self._decode_json_field(item.get("headers_redacted"), {})
        return item

    def list_traces(
        self,
        limit: int = 100,
        offset: int = 0,
        *,
        source: str | None = None,
        status: str | None = None,
        event_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        args: list[Any] = []
        if source is not None:
            clauses.append("source=?")
            args.append(source)
        if status is not None:
            clauses.append("status=?")
            args.append(status)
        if event_id is not None:
            clauses.append("event_id=?")
            args.append(event_id)
        if idempotency_key is not None:
            clauses.append("idempotency_key=?")
            args.append(idempotency_key)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) AS c FROM traces {where}", args).fetchone()["c"]
            rows = db.execute(
                f"""SELECT * FROM traces {where}
                    ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?""",
                (*args, limit, offset),
            ).fetchall()
        return [self._format_trace_row(row) for row in rows], total

    def get_event_traces(self, event_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM traces WHERE event_id=? ORDER BY created_at ASC, rowid ASC",
                (event_id,),
            ).fetchall()
        return [self._format_trace_row(row) for row in rows]

    def record_idempotency_conflict(
        self,
        source: str,
        dedupe_key: str,
        event_id: str,
    ) -> dict[str, Any]:
        """Atomically record a per-(source, idempotency_key) conflict and deduplicate alerting."""
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """INSERT INTO idempotency_conflicts
                        (source, dedupe_key, event_id, conflict_count, first_seen_at, last_seen_at)
                        VALUES (?, ?, ?, 1, ?, ?)
                        ON CONFLICT(source, dedupe_key) DO UPDATE SET
                            conflict_count = conflict_count + 1,
                            last_seen_at = excluded.last_seen_at""",
                    (source, dedupe_key, event_id, now, now),
                )
                row = self._row(
                    db.execute(
                        "SELECT * FROM idempotency_conflicts WHERE source=? AND dedupe_key=?",
                        (source, dedupe_key),
                    ).fetchone()
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        assert row is not None
        count = int(row["conflict_count"])
        return {
            "source": row["source"],
            "idempotency_key": row["dedupe_key"],
            "event_id": row["event_id"],
            "conflict_count": count,
            "first_conflict": count == 1,
            "alert_deduplicated": count > 1,
            "first_seen_at": row["first_seen_at"],
            "last_seen_at": row["last_seen_at"],
        }

    def get_idempotency_conflict(self, source: str, dedupe_key: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = self._row(
                db.execute(
                    "SELECT * FROM idempotency_conflicts WHERE source=? AND dedupe_key=?",
                    (source, dedupe_key),
                ).fetchone()
            )
        if row is None:
            return None
        count = int(row["conflict_count"])
        return {
            "source": row["source"],
            "idempotency_key": row["dedupe_key"],
            "event_id": row["event_id"],
            "conflict_count": count,
            "first_conflict": count == 1,
            "alert_deduplicated": count > 1,
            "first_seen_at": row["first_seen_at"],
            "last_seen_at": row["last_seen_at"],
        }
