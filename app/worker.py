"""Delivery and replay operations."""

import asyncio
import logging

import httpx

from app.alerts import alert_dead_letter
from app.config import Settings
from app.storage import Storage

logger = logging.getLogger(__name__)


class ReplayWorker:
    def __init__(self, storage: Storage, settings: Settings, client: httpx.AsyncClient):
        self.storage = storage
        self.settings = settings
        self.client = client

    async def deliver(self, event: dict) -> str:
        error = None
        try:
            response = await self.client.post(
                self.settings.target_webhook_url,
                content=event["payload"],
                headers={
                    "Content-Type": event["content_type"],
                    "X-Webhook-Source": event["source"],
                    "X-Webhook-Event-Id": event["id"],
                },
            )
            if not 200 <= response.status_code < 300:
                error = f"Target returned HTTP {response.status_code}"
        except httpx.RequestError as exc:
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
        status = self.storage.complete(
            event["id"], event["attempts"], error=error,
            max_retries=self.settings.max_retries,
            base_seconds=self.settings.retry_base_seconds,
            cap_seconds=self.settings.retry_max_seconds,
        )
        if status == "dead_letter":
            await alert_dead_letter(self.client, self.settings, event)
        return status or "claim_expired"

    async def replay_event(self, event_id: str, *, reset_dead: bool = False) -> str | None:
        event = self.storage.claim(event_id, self.settings.delivery_lease_seconds,
                                   force=True, reset_dead=reset_dead)
        return await self.deliver(event) if event else None

    async def run_once(self) -> bool:
        event = self.storage.claim_due(self.settings.delivery_lease_seconds)
        if event is None:
            return False
        await self.deliver(event)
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
