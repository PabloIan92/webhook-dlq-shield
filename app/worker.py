"""Delivery and replay operations with structured trace instrumentation."""

import asyncio
import logging
import time

import httpx

from app.alerts import alert_dead_letter
from app.config import Settings
from app.storage import Storage
from app.validation import sanitize_text

logger = logging.getLogger(__name__)


class ReplayWorker:
    def __init__(self, storage: Storage, settings: Settings, client: httpx.AsyncClient):
        self.storage = storage
        self.settings = settings
        self.client = client

    async def deliver(
        self,
        event: dict,
        *,
        stage: str = "delivery",
        headers_redacted: dict[str, str] | None = None,
    ) -> str:
        t0 = time.perf_counter()
        error: str | None = None
        http_status: int | None = None

        if not self.settings.is_target_host_allowed(self.settings.target_webhook_url):
            error = "Target host blocked by ALLOWED_TARGET_HOSTS"
        else:
            try:
                response = await self.client.post(
                    self.settings.target_webhook_url,
                    content=event["payload"],
                    follow_redirects=False,
                    headers={
                        "Content-Type": event["content_type"],
                        "X-Webhook-Source": event["source"],
                        "X-Webhook-Event-Id": event["id"],
                        "X-Idempotency-Key": event["dedupe_key"],
                    },
                )
                http_status = response.status_code
                if not 200 <= response.status_code < 300:
                    error = f"Target returned HTTP {response.status_code}"
            except httpx.RequestError as exc:
                error = sanitize_text(f"{type(exc).__name__}: {str(exc)[:300]}")
        latency_ms = (time.perf_counter() - t0) * 1000.0
        status = self.storage.complete(
            event["id"], event["attempts"], error=error,
            max_retries=self.settings.max_retries,
            base_seconds=self.settings.retry_base_seconds,
            cap_seconds=self.settings.retry_max_seconds,
            jitter_ratio=self.settings.retry_jitter_ratio,
        )
        if status is not None:
            if error is None:
                trace_status = "replayed" if stage == "replay" else "delivered"
            else:
                trace_status = "failed_delivery"
            self.storage.record_trace(
                event_id=event["id"],
                idempotency_key=event["dedupe_key"],
                source=event["source"],
                stage=stage,
                status=trace_status,
                latency_ms=latency_ms,
                attempt=event["attempts"],
                http_status=http_status,
                validation_errors=[],
                error=error,
                headers_redacted=headers_redacted,
            )
        if status == "dead_letter":
            await alert_dead_letter(self.client, self.settings, event)
        return status or "claim_expired"

    async def replay_event(
        self,
        event_id: str,
        *,
        reset_dead: bool = False,
        allow_rejected: bool = False,
        headers_redacted: dict[str, str] | None = None,
    ) -> str | None:
        event = self.storage.claim(
            event_id,
            self.settings.delivery_lease_seconds,
            force=True,
            reset_dead=reset_dead,
            allow_rejected=allow_rejected,
        )
        if not event:
            return None
        return await self.deliver(event, stage="replay", headers_redacted=headers_redacted)

    async def run_once(self) -> bool:
        event = self.storage.claim_due(self.settings.delivery_lease_seconds)
        if event is None:
            return False
        await self.deliver(event, stage="delivery")
        return True

    async def run(self) -> None:
        while True:
            try:
                worked = await self.run_once()
                if not worked:
                    await asyncio.sleep(self.settings.worker_interval_seconds)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Replay worker iteration failed")
                await asyncio.sleep(self.settings.worker_interval_seconds)
