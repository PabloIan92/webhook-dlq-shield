"""Delivery and replay operations with structured trace instrumentation."""

import asyncio
from datetime import datetime, timezone
import ipaddress
import logging
import socket
import time
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.alerts import alert_dead_letter
from app.config import Settings
from app.storage import Storage
from app.validation import sanitize_text

logger = logging.getLogger(__name__)


EXPLICIT_DISALLOWED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),       # RFC 1122 "this network"
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.ip_network("192.0.0.0/24"),    # RFC 6890 IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),   # RFC 2544 benchmarking
    ipaddress.ip_network("fc00::/7"),        # RFC 4193 IPv6 Unique Local (ULA)
)


def _is_disallowed_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if any(addr in net for net in EXPLICIT_DISALLOWED_NETWORKS):
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def resolve_and_pin_target(url: str) -> tuple[str, str, str]:
    """Resolve target host once, reject private/internal IPs, and return (pinned_url, host_header, sni_hostname)."""
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Target URL missing hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for {hostname}")

    pinned_ip: str | None = None
    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if _is_disallowed_ip(ip_str):
            raise ValueError(f"Target host resolved to disallowed private/internal IP: {ip_str}")
        if pinned_ip is None:
            pinned_ip = ip_str
    assert pinned_ip is not None

    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if parsed.scheme == "https" else 80
    if port != default_port:
        ip_netloc = f"{ip_netloc}:{port}"
    host_header = f"{hostname}:{port}" if parsed.port else hostname
    pinned_url = urlunsplit((parsed.scheme, ip_netloc, parsed.path, parsed.query, parsed.fragment))
    return pinned_url, host_header, hostname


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
                post_url = self.settings.target_webhook_url
                received_iso = datetime.fromtimestamp(
                    float(event["created_at"]), tz=timezone.utc
                ).isoformat().replace("+00:00", "Z")
                req_headers = {
                    "Content-Type": event["content_type"],
                    "X-Webhook-Source": event["source"],
                    "X-Webhook-Event-Id": event["id"],
                    "X-Idempotency-Key": event["dedupe_key"],
                    "X-Webhook-Received-At": received_iso,
                    "X-Webhook-Replayed": "true" if stage == "replay" else "false",
                }
                req_extensions: dict[str, str] | None = None
                if self.settings.block_private_target_ips:
                    pinned_url, host_header, sni_host = resolve_and_pin_target(post_url)
                    post_url = pinned_url
                    req_headers["Host"] = host_header
                    if post_url.startswith("https://"):
                        req_extensions = {"sni_hostname": sni_host}

                post_kwargs: dict = {
                    "content": event["payload"],
                    "headers": req_headers,
                }
                if req_extensions:
                    post_kwargs["extensions"] = req_extensions

                response = await self.client.post(
                    post_url,
                    follow_redirects=False,
                    **post_kwargs,
                )
                http_status = response.status_code
                if not 200 <= response.status_code < 300:
                    error = f"Target returned HTTP {response.status_code}"
            except (httpx.RequestError, ValueError, OSError) as exc:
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
