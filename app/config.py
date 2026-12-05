"""Environment based configuration."""

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    target_webhook_url: str
    database_path: str = "data/shield.sqlite3"
    webhook_secret: str = ""
    admin_api_key: str = ""
    max_retries: int = 5
    retry_base_seconds: float = 5.0
    retry_max_seconds: float = 3600.0
    worker_interval_seconds: float = 2.0
    delivery_timeout_seconds: float = 10.0
    delivery_lease_seconds: float = 30.0
    max_payload_bytes: int = 1_048_576
    alert_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    redis_url: str = ""  # Reserved for a future distributed queue adapter.

    def validate(self) -> "Settings":
        if not self.target_webhook_url.startswith(("http://", "https://")):
            raise ValueError("TARGET_WEBHOOK_URL must be an HTTP(S) URL")
        if self.max_retries < 0 or self.retry_base_seconds <= 0:
            raise ValueError("MAX_RETRIES must be nonnegative and RETRY_BASE_SECONDS positive")
        if self.retry_max_seconds <= 0 or self.worker_interval_seconds <= 0:
            raise ValueError("Retry cap and worker interval must be positive")
        if self.delivery_timeout_seconds <= 0 or self.delivery_lease_seconds <= self.delivery_timeout_seconds:
            raise ValueError("Delivery lease must exceed delivery timeout")
        if self.max_payload_bytes <= 0:
            raise ValueError("MAX_PAYLOAD_BYTES must be positive")
        return self


def load_settings() -> Settings:
    load_dotenv(Path(".env"))
    return Settings(
        target_webhook_url=os.getenv("TARGET_WEBHOOK_URL", ""),
        database_path=os.getenv("DATABASE_PATH", "data/shield.sqlite3"),
        webhook_secret=os.getenv("WEBHOOK_SECRET", ""),
        admin_api_key=os.getenv("ADMIN_API_KEY", ""),
        max_retries=int(os.getenv("MAX_RETRIES", "5")),
        retry_base_seconds=float(os.getenv("RETRY_BASE_SECONDS", "5")),
        retry_max_seconds=float(os.getenv("RETRY_MAX_SECONDS", "3600")),
        worker_interval_seconds=float(os.getenv("WORKER_INTERVAL_SECONDS", "2")),
        delivery_timeout_seconds=float(os.getenv("DELIVERY_TIMEOUT_SECONDS", "10")),
        delivery_lease_seconds=float(os.getenv("DELIVERY_LEASE_SECONDS", "30")),
        max_payload_bytes=int(os.getenv("MAX_PAYLOAD_BYTES", "1048576")),
        alert_webhook_url=os.getenv("ALERT_WEBHOOK_URL", ""),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
        redis_url=os.getenv("REDIS_URL", ""),
    ).validate()
