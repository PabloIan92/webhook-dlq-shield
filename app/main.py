"""Webhook DLQ Shield HTTP API."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import json
import logging
import re
import time

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
import httpx

from app.alerts import alert_idempotency_conflict
from app.config import Settings, load_settings
from app.storage import Storage, VALID_EVENT_STATUSES
from app.validation import (
    compute_canonical_payload_hash_with_ignored,
    compute_idempotency_key,
    resolve_idempotency_headers,
    sanitize_headers,
    validate_webhook_payload,
)
from app.worker import ReplayWorker

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None,
               transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = (settings or load_settings()).validate()
    storage = Storage(settings.database_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with httpx.AsyncClient(timeout=settings.delivery_timeout_seconds,
                                     transport=transport) as client:
            worker = ReplayWorker(storage, settings, client)
            app.state.worker = worker
            task = asyncio.create_task(worker.run(), name="dlq-replay-worker")
            try:
                yield
            finally:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    app = FastAPI(title="Webhook DLQ Shield", version="1.1.0", lifespan=lifespan)
    app.state.storage = storage
    app.state.settings = settings

    def require_admin(key: str | None) -> None:
        if settings.admin_api_key and not hmac.compare_digest(key or "", settings.admin_api_key):
            raise HTTPException(status_code=401, detail="Invalid admin API key")

    @app.post("/webhooks/{source}")
    async def intake(source: str, request: Request,
                     x_webhook_signature: str | None = Header(default=None)):
        t0 = time.perf_counter()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", source):
            raise HTTPException(status_code=400, detail="Invalid source")

        explicit_key, key_error = resolve_idempotency_headers(request.headers)
        if key_error:
            raise HTTPException(status_code=400, detail=key_error)

        redacted_headers = sanitize_headers(request.headers)
        content_type = request.headers.get("content-type", "application/octet-stream")[:200]

        body = bytearray()
        hasher = hashlib.sha256(f"{source}:".encode("utf-8"))
        exceeded = False
        hashed_bytes = 0
        hash_cap = max(settings.max_payload_bytes * 4, 1_048_576)

        async for chunk in request.stream():
            if not exceeded and len(body) + len(chunk) <= settings.max_payload_bytes:
                body.extend(chunk)
                hasher.update(chunk)
                hashed_bytes += len(chunk)
            else:
                exceeded = True
                if len(body) < settings.max_payload_bytes:
                    take = settings.max_payload_bytes - len(body)
                    body.extend(chunk[:take])
                if hashed_bytes < hash_cap:
                    remaining = hash_cap - hashed_bytes
                    hasher.update(chunk[:remaining])
                    hashed_bytes += len(chunk)

        if exceeded:
            dedupe_key = explicit_key or hasher.hexdigest()
            errors = [{
                "field": "body",
                "code": "payload_too_large",
                "message": f"Payload exceeds max_payload_bytes ({settings.max_payload_bytes})",
            }]
            event, inserted = storage.insert_rejected_event(
                source, dedupe_key, bytes(body), content_type, errors, errors[0]["message"]
            )
            trace = storage.record_trace(
                event_id=event["id"],
                idempotency_key=dedupe_key,
                source=source,
                stage="validation",
                status="rejected_validation",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                attempt=0,
                http_status=413,
                validation_errors=errors,
                error=errors[0]["message"],
                headers_redacted=redacted_headers,
            )
            return JSONResponse(
                status_code=413,
                content={
                    "detail": "Payload too large",
                    "status": "rejected_validation",
                    "event_id": event["id"],
                    "idempotency_key": dedupe_key,
                    "deduplicated": not inserted,
                    "errors": errors,
                },
                headers={"X-Trace-Id": trace["trace_id"], "X-Idempotency-Key": dedupe_key},
            )

        payload = bytes(body)
        dedupe_key = explicit_key or compute_idempotency_key(
            source, payload, ignore_fields=settings.idempotency_ignore_fields
        )

        if settings.webhook_secret:
            expected = hmac.new(settings.webhook_secret.encode(), payload, hashlib.sha256).hexdigest()
            supplied = (x_webhook_signature or "").removeprefix("sha256=")
            if not hmac.compare_digest(expected, supplied):
                storage.record_trace(
                    event_id=None,
                    idempotency_key=dedupe_key,
                    source=source,
                    stage="auth",
                    status="rejected_auth",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    attempt=0,
                    http_status=401,
                    validation_errors=[{
                        "field": "header:X-Webhook-Signature",
                        "code": "invalid_signature",
                        "message": "Invalid webhook signature",
                    }],
                    error="Invalid webhook signature",
                    headers_redacted=redacted_headers,
                )
                raise HTTPException(status_code=401, detail="Invalid webhook signature")

        validation = validate_webhook_payload(payload, request.headers, source, settings)
        if not validation.valid:
            event, inserted = storage.insert_rejected_event(
                source, dedupe_key, payload, content_type,
                validation.errors, validation.summary,
            )
            trace = storage.record_trace(
                event_id=event["id"],
                idempotency_key=dedupe_key,
                source=source,
                stage="validation",
                status="rejected_validation",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                attempt=0,
                http_status=validation.http_status,
                validation_errors=validation.errors,
                error=validation.summary,
                headers_redacted=redacted_headers,
            )
            return JSONResponse(
                status_code=validation.http_status,
                content={
                    "detail": "Payload validation failed",
                    "status": "rejected_validation",
                    "event_id": event["id"],
                    "idempotency_key": dedupe_key,
                    "deduplicated": not inserted,
                    "errors": validation.errors,
                },
                headers={"X-Trace-Id": trace["trace_id"], "X-Idempotency-Key": dedupe_key},
            )

        event, inserted = storage.insert_event(
            source, dedupe_key, payload, content_type,
        )
        if not inserted:
            existing_payload_hash, existing_ignored = compute_canonical_payload_hash_with_ignored(
                bytes(event["payload"]), ignore_fields=settings.idempotency_ignore_fields
            )
            new_payload_hash, new_ignored = compute_canonical_payload_hash_with_ignored(
                payload, ignore_fields=settings.idempotency_ignore_fields
            )
            stripped_fields = tuple(sorted(set(existing_ignored) | set(new_ignored)))
            if stripped_fields:
                try:
                    logger.info(
                        "idempotency_ignored_fields_stripped idempotency_key=%s fields=%s",
                        dedupe_key,
                        ",".join(stripped_fields),
                    )
                except Exception:
                    pass
            if existing_payload_hash != new_payload_hash:
                # Idempotency key reused with a different payload
                stored_prefix = existing_payload_hash[:12]
                incoming_prefix = new_payload_hash[:12]
                conflict = storage.record_idempotency_conflict(
                    source, dedupe_key, event["id"]
                )
                conflict_count = conflict["conflict_count"]
                alert_deduplicated = conflict["alert_deduplicated"]
                trace = storage.record_trace(
                    event_id=event["id"],
                    idempotency_key=dedupe_key,
                    source=source,
                    stage="intake",
                    status="idempotency_conflict",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    attempt=0,
                    http_status=409,
                    validation_errors=[],
                    error="Idempotency key reused with a different payload",
                    headers_redacted=redacted_headers,
                )
                if conflict["first_conflict"]:
                    try:
                        logger.warning(
                            "idempotency_conflict_detected source=%s idempotency_key=%s event_id=%s existing_status=%s stored_hash_prefix=%s incoming_hash_prefix=%s",
                            source,
                            dedupe_key,
                            event["id"],
                            event["status"],
                            stored_prefix,
                            incoming_prefix,
                        )
                    except Exception:
                        pass
                    worker = getattr(request.app.state, "worker", None)
                    if worker is not None and (
                        settings.alert_webhook_url
                        or (settings.telegram_bot_token and settings.telegram_chat_id)
                    ):
                        await alert_idempotency_conflict(
                            worker.client,
                            settings,
                            event,
                            stored_hash_prefix=stored_prefix,
                            incoming_hash_prefix=incoming_prefix,
                            conflict_count=conflict_count,
                        )
                return JSONResponse(
                    status_code=409,
                    content={
                        "detail": "Idempotency key reused with a different payload",
                        "status": "idempotency_conflict",
                        "event_id": event["id"],
                        "idempotency_key": dedupe_key,
                        "existing_status": event["status"],
                        "stored_hash_prefix": stored_prefix,
                        "incoming_hash_prefix": incoming_prefix,
                        "conflict_count": conflict_count,
                        "alert_deduplicated": alert_deduplicated,
                    },
                    headers={"X-Trace-Id": trace["trace_id"], "X-Idempotency-Key": dedupe_key},
                )
            # Canonical forms match: true duplicate, return 200 duplicate_ignored
            trace = storage.record_trace(
                event_id=event["id"],
                idempotency_key=dedupe_key,
                source=source,
                stage="intake",
                status="duplicate_ignored",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                attempt=0,
                http_status=200,
                validation_errors=[],
                headers_redacted=redacted_headers,
            )
            return JSONResponse(
                status_code=200,
                content={"status": "duplicate_ignored", "event_id": event["id"]},
                headers={"X-Trace-Id": trace["trace_id"], "X-Idempotency-Key": dedupe_key},
            )

        claimed = storage.claim(event["id"], settings.delivery_lease_seconds)
        if claimed:
            await request.app.state.worker.deliver(
                claimed, stage="delivery", headers_redacted=redacted_headers
            )
        return JSONResponse(
            status_code=202,
            content={"status": "accepted", "event_id": event["id"]},
            headers={"X-Idempotency-Key": dedupe_key},
        )

    @app.get("/dlq")
    def list_dlq(x_admin_api_key: str | None = Header(default=None),
                 limit: int = Query(default=100, ge=1, le=500),
                 offset: int = Query(default=0, ge=0),
                 status: str | None = Query(default=None)):
        require_admin(x_admin_api_key)
        if status is not None and status not in VALID_EVENT_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid status filter")
        return {
            "events": storage.list_failed(limit, offset, status=status),
            "limit": limit,
            "offset": offset,
        }

    @app.post("/dlq/replay")
    async def replay_all(request: Request, x_admin_api_key: str | None = Header(default=None),
                         limit: int = Query(default=100, ge=1, le=500)):
        require_admin(x_admin_api_key)
        redacted_headers = sanitize_headers(request.headers)
        results = []
        for event_id in storage.replay_candidates(limit):
            status = await request.app.state.worker.replay_event(
                event_id, headers_redacted=redacted_headers
            )
            if status:
                results.append({"event_id": event_id, "status": status})
        return {"replayed": len(results), "results": results}

    @app.post("/dlq/{event_id}/replay")
    async def replay_one(event_id: str, request: Request,
                         x_admin_api_key: str | None = Header(default=None)):
        t0 = time.perf_counter()
        require_admin(x_admin_api_key)
        redacted_headers = sanitize_headers(request.headers)
        event = storage.get_event(event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="Event not found")

        if event["status"] == "delivered":
            trace = storage.record_trace(
                event_id=event["id"],
                idempotency_key=event["dedupe_key"],
                source=event["source"],
                stage="replay",
                status="already_delivered",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                attempt=event["attempts"],
                http_status=200,
                validation_errors=[],
                headers_redacted=redacted_headers,
            )
            return {
                "event_id": event_id,
                "status": "already_delivered",
                "replayed": False,
                "trace_id": trace["trace_id"],
            }

        if event["status"] == "rejected_validation":
            if len(event["payload"]) > settings.max_payload_bytes:
                errors = [{
                    "field": "body",
                    "code": "payload_too_large",
                    "message": f"Payload exceeds max_payload_bytes ({settings.max_payload_bytes})",
                }]
            else:
                recheck = validate_webhook_payload(
                    event["payload"],
                    {"content-type": event["content_type"]},
                    event["source"],
                    settings,
                )
                errors = [] if recheck.valid else recheck.errors
            if errors:
                trace = storage.record_trace(
                    event_id=event["id"],
                    idempotency_key=event["dedupe_key"],
                    source=event["source"],
                    stage="replay",
                    status="rejected_validation",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    attempt=event["attempts"],
                    http_status=422,
                    validation_errors=errors,
                    error="Event failed validation on replay",
                    headers_redacted=redacted_headers,
                )
                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": "Event failed validation on replay",
                        "event_id": event_id,
                        "status": "rejected_validation",
                        "errors": errors,
                        "trace_id": trace["trace_id"],
                    },
                )
            status = await request.app.state.worker.replay_event(
                event_id, allow_rejected=True, headers_redacted=redacted_headers
            )
            if status is None:
                raise HTTPException(status_code=409, detail="Event is not replayable")
            return {"event_id": event_id, "status": status}

        status = await request.app.state.worker.replay_event(
            event_id, reset_dead=True, headers_redacted=redacted_headers
        )
        if status is None:
            raise HTTPException(status_code=409, detail="Event is not replayable")
        return {"event_id": event_id, "status": status}

    @app.get("/traces")
    def list_traces(
        x_admin_api_key: str | None = Header(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        source: str | None = Query(default=None),
        status: str | None = Query(default=None),
        event_id: str | None = Query(default=None),
        idempotency_key: str | None = Query(default=None),
    ):
        require_admin(x_admin_api_key)
        traces, total = storage.list_traces(
            limit, offset,
            source=source, status=status, event_id=event_id, idempotency_key=idempotency_key,
        )
        return {"traces": traces, "limit": limit, "offset": offset, "total": total}

    @app.get("/dlq/{event_id}/traces")
    def event_traces(event_id: str, x_admin_api_key: str | None = Header(default=None)):
        require_admin(x_admin_api_key)
        event = storage.get_event(event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="Event not found")
        return {"event_id": event_id, "traces": storage.get_event_traces(event_id)}

    @app.get("/stats")
    def stats(x_admin_api_key: str | None = Header(default=None),
              include_validation: bool = Query(default=False),
              include_by_source: bool = Query(default=False),
              include_reconciliation: bool = Query(default=False)):
        require_admin(x_admin_api_key)
        data = storage.stats(
            include_validation=include_validation,
            include_by_source=include_by_source,
            include_reconciliation=True,
        )
        unmatched_delta = data["reconciliation"]["unmatched_delta"]
        if not include_reconciliation:
            data.pop("reconciliation", None)
        return JSONResponse(
            content=data,
            headers={"X-Reconciliation-Unmatched-Delta": str(unmatched_delta)},
        )

    @app.get("/reconcile/ids")
    def reconcile_ids(
        x_admin_api_key: str | None = Header(default=None),
        since: float | None = Query(default=None, ge=0.0),
        until: float | None = Query(default=None, ge=0.0),
        edge_slack_seconds: float = Query(default=7200.0, ge=0.0, le=86400.0),
        source: str | None = Query(default=None),
        limit: int = Query(default=1000, ge=1, le=5000),
        cursor: str | None = Query(default=None),
    ):
        require_admin(x_admin_api_key)
        if cursor is not None and (since is None or until is None):
            raise HTTPException(
                status_code=422,
                detail="When using cursor pagination, pass explicit pinned 'since' and 'until' timestamps",
            )
        now = time.time()
        window_until = now if until is None else until
        window_since = max(0.0, window_until - 86400.0) if since is None else since
        try:
            return storage.reconcile_id_sets(
                since=window_since,
                until=window_until,
                edge_slack_seconds=edge_slack_seconds,
                source=source,
                limit=limit,
                cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    @app.get("/health")
    def health():
        try:
            with storage.connect() as db:
                db.execute("SELECT 1")
        except Exception:
            raise HTTPException(status_code=503, detail="Database unavailable")
        return {"status": "ok"}

    return app


app = create_app()
