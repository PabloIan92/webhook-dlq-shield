"""Optional dead-letter notifications."""

import logging

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


async def alert_dead_letter(client: httpx.AsyncClient, settings: Settings,
                            event: dict) -> None:
    message = (f"Webhook DLQ Shield: event {event['id']} from {event['source']} "
               f"reached dead_letter after {event['attempts']} attempts.")
    if settings.alert_webhook_url:
        try:
            response = await client.post(
                settings.alert_webhook_url,
                json={"text": message},
                follow_redirects=False,
            )
            response.raise_for_status()
        except httpx.HTTPError:
            logger.error("Alert webhook failed for event %s", event["id"])
    if settings.telegram_bot_token and settings.telegram_chat_id:
        try:
            response = await client.post(
                f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage",
                json={"chat_id": settings.telegram_chat_id, "text": message},
                follow_redirects=False,
            )
            response.raise_for_status()
        except httpx.HTTPError:
            logger.error("Telegram alert failed for event %s", event["id"])
