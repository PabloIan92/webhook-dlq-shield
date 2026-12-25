"""Environment based configuration."""

from dataclasses import dataclass
import json
import os
from urllib.parse import urlparse
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_tuple(value: str | None) -> tuple[str, ...]:
    if not value or not value.strip():
        return ()
    stripped = value.strip()
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if not isinstance(parsed, list):
            raise ValueError("List setting must be a JSON array")
        return tuple(str(item).strip() for item in parsed if str(item).strip())
    return tuple(item.strip() for item in stripped.split(",") if item.strip())


def _parse_json_object(value: str | None, name: str) -> dict[str, Any] | None:
    if not value or not value.strip():
        return None
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise ValueError(f"{name} must be a JSON object")
    return parsed


@dataclass(frozen=True)
class Settings:
    target_webhook_url: str
    database_path: str = "data/shield.sqlite3"
    webhook_secret: str = ""
    admin_api_key: str = ""
    max_retries: int = 5
    retry_base_seconds: float = 5.0
    retry_max_seconds: float = 3600.0
    retry_jitter_ratio: float = 0.2
    worker_interval_seconds: float = 2.0
    delivery_timeout_seconds: float = 10.0
    delivery_lease_seconds: float = 30.0
    max_payload_bytes: int = 1_048_576
    strict_validation: bool = False
    require_json_content_type: bool = False
    allow_non_object_json: bool = False
    strict_additional_properties: bool = False
    required_headers: tuple[str, ...] = ()
    required_fields: tuple[str, ...] = ()
    allowed_fields: tuple[str, ...] = ()
    payload_schema: dict[str, Any] | None = None
    source_schemas: dict[str, dict[str, Any]] | None = None
    alert_webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    redis_url: str = ""  # Reserved for a future distributed queue adapter.
    allowed_target_hosts: tuple[str, ...] = ()
    block_private_target_ips: bool = False
    idempotency_ignore_fields: tuple[str, ...] = ()

    def is_target_host_allowed(self, url: str) -> bool:
        hostname = urlparse(url).hostname
        if not hostname:
            return False
        normalized = hostname.lower()
        if not self.allowed_target_hosts:
            return True
        return normalized in {h.lower() for h in self.allowed_target_hosts}

    def schema_for_source(self, source: str) -> dict[str, Any] | None:
        if self.source_schemas and source in self.source_schemas:
            return self.source_schemas[source]
        return self.payload_schema

    def validate(self) -> "Settings":
        if not self.target_webhook_url.startswith(("http://", "https://")):
            raise ValueError("TARGET_WEBHOOK_URL must be an HTTP(S) URL")
        if not self.is_target_host_allowed(self.target_webhook_url):
            raise ValueError("TARGET_WEBHOOK_URL host is not in ALLOWED_TARGET_HOSTS")
        if self.max_retries < 0 or self.retry_base_seconds <= 0:
            raise ValueError("MAX_RETRIES must be nonnegative and RETRY_BASE_SECONDS positive")
        if not (0.0 <= self.retry_jitter_ratio <= 1.0):
            raise ValueError("RETRY_JITTER_RATIO must be between 0.0 and 1.0")
        if self.retry_max_seconds <= 0 or self.worker_interval_seconds <= 0:
            raise ValueError("Retry cap and worker interval must be positive")
        if self.delivery_timeout_seconds <= 0 or self.delivery_lease_seconds <= self.delivery_timeout_seconds:
            raise ValueError("Delivery lease must exceed delivery timeout")
        if self.max_payload_bytes <= 0:
            raise ValueError("MAX_PAYLOAD_BYTES must be positive")
        if self.payload_schema is not None and not isinstance(self.payload_schema, dict):
            raise ValueError("payload_schema must be a dict")
        if self.source_schemas is not None:
            if not isinstance(self.source_schemas, dict) or not all(
                isinstance(k, str) and isinstance(v, dict) for k, v in self.source_schemas.items()
            ):
                raise ValueError("source_schemas must map source names to schema dicts")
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
        retry_jitter_ratio=float(os.getenv("RETRY_JITTER_RATIO", "0.2")),
        worker_interval_seconds=float(os.getenv("WORKER_INTERVAL_SECONDS", "2")),
        delivery_timeout_seconds=float(os.getenv("DELIVERY_TIMEOUT_SECONDS", "10")),
        delivery_lease_seconds=float(os.getenv("DELIVERY_LEASE_SECONDS", "30")),
        max_payload_bytes=int(os.getenv("MAX_PAYLOAD_BYTES", "1048576")),
        strict_validation=_parse_bool(os.getenv("STRICT_VALIDATION"), False),
        require_json_content_type=_parse_bool(os.getenv("REQUIRE_JSON_CONTENT_TYPE"), False),
        allow_non_object_json=_parse_bool(os.getenv("ALLOW_NON_OBJECT_JSON"), False),
        strict_additional_properties=_parse_bool(os.getenv("STRICT_ADDITIONAL_PROPERTIES"), False),
        required_headers=_parse_tuple(os.getenv("REQUIRED_HEADERS")),
        required_fields=_parse_tuple(os.getenv("REQUIRED_FIELDS")),
        allowed_fields=_parse_tuple(os.getenv("ALLOWED_FIELDS")),
        payload_schema=_parse_json_object(os.getenv("PAYLOAD_SCHEMA_JSON"), "PAYLOAD_SCHEMA_JSON"),
        source_schemas=_parse_json_object(os.getenv("SOURCE_SCHEMAS_JSON"), "SOURCE_SCHEMAS_JSON"),
        alert_webhook_url=os.getenv("ALERT_WEBHOOK_URL", ""),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
        redis_url=os.getenv("REDIS_URL", ""),
        allowed_target_hosts=_parse_tuple(os.getenv("ALLOWED_TARGET_HOSTS")),
        block_private_target_ips=_parse_bool(os.getenv("BLOCK_PRIVATE_TARGET_IPS"), False),
        idempotency_ignore_fields=_parse_tuple(os.getenv("IDEMPOTENCY_IGNORE_FIELDS")),
    ).validate()
