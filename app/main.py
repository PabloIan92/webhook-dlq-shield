"""Webhook DLQ Shield HTTP API."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import hmac
import re

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
import httpx

from app.config import Settings, load_settings
from app.storage import Storage
from app.worker import ReplayWorker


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

    app = FastAPI(title="Webhook DLQ Shield", version="1.0.0", lifespan=lifespan)
    app.state.storage = storage
    app.state.settings = settings

    def require_admin(key: str | None) -> None:
        if settings.admin_api_key and not hmac.compare_digest(
            (key or "").encode("utf-8", "surrogateescape"), settings.admin_api_key.encode()
        ):
            raise HTTPException(status_code=401, detail="Invalid admin API key")

    @app.post("/webhooks/{source}")
    async def intake(source: str, request: Request,
                     x_webhook_signature: str | None = Header(default=None),
                     x_idempotency_key: str | None = Header(default=None)):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", source):
            raise HTTPException(status_code=400, detail="Invalid source")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > settings.max_payload_bytes:
                raise HTTPException(status_code=413, detail="Payload too large")
            body.extend(chunk)
        payload = bytes(body)
        if settings.webhook_secret:
            expected = hmac.new(settings.webhook_secret.encode(), payload, hashlib.sha256).hexdigest()
            supplied = (x_webhook_signature or "").removeprefix("sha256=")
            if not hmac.compare_digest(expected.encode(), supplied.encode("utf-8", "surrogateescape")):
                raise HTTPException(status_code=401, detail="Invalid webhook signature")
        if x_idempotency_key is not None and not (1 <= len(x_idempotency_key) <= 255):
            raise HTTPException(status_code=400, detail="Invalid idempotency key")
        dedupe_key = x_idempotency_key or hashlib.sha256(payload).hexdigest()
        event, inserted = storage.insert_event(
            source, dedupe_key, payload,
            request.headers.get("content-type", "application/octet-stream")[:200],
        )
        if not inserted:
            return JSONResponse(status_code=200, content={"status": "duplicate_ignored", "event_id": event["id"]})
        claimed = storage.claim(event["id"], settings.delivery_lease_seconds)
        if claimed:
            await request.app.state.worker.deliver(claimed)
        return JSONResponse(status_code=202, content={"status": "accepted", "event_id": event["id"]})

    @app.get("/dlq")
    def list_dlq(x_admin_api_key: str | None = Header(default=None),
                 limit: int = Query(default=100, ge=1, le=500),
                 offset: int = Query(default=0, ge=0)):
        require_admin(x_admin_api_key)
        return {"events": storage.list_failed(limit, offset), "limit": limit, "offset": offset}

    @app.post("/dlq/replay")
    async def replay_all(request: Request, x_admin_api_key: str | None = Header(default=None),
                         limit: int = Query(default=100, ge=1, le=500)):
        require_admin(x_admin_api_key)
        results = []
        for event_id in storage.replay_candidates(limit):
            status = await request.app.state.worker.replay_event(event_id)
            if status:
                results.append({"event_id": event_id, "status": status})
        return {"replayed": len(results), "results": results}

    @app.post("/dlq/{event_id}/replay")
    async def replay_one(event_id: str, request: Request,
                         x_admin_api_key: str | None = Header(default=None)):
        require_admin(x_admin_api_key)
        event = storage.get_event(event_id)
        if event is None:
            raise HTTPException(status_code=404, detail="Event not found")
        status = await request.app.state.worker.replay_event(event_id, reset_dead=True)
        if status is None:
            raise HTTPException(status_code=409, detail="Event is not replayable")
        return {"event_id": event_id, "status": status}

    @app.get("/stats")
    def stats(x_admin_api_key: str | None = Header(default=None)):
        require_admin(x_admin_api_key)
        return storage.stats()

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
