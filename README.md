# Webhook DLQ Shield

**Zero-Loss Lead & Event Reconciliation Engine**

> **Try the Free Client-Side Webhook DLQ & Idempotency Reliability Lab (CSP `connect-src 'none'`):**
> **[https://pabloian92.github.io/webhook-dlq-shield/](https://pabloian92.github.io/webhook-dlq-shield/)** — Audit Stripe/GoHighLevel/Shopify/n8n payloads locally, compute deterministic SHA-256 idempotency keys, simulate outage backoff schedules, and copy HMAC + SQLite WAL guards.
> **Production Blueprint ($99 / $499 DFY):** [https://pablian.gumroad.com/l/dtczmd](https://pablian.gumroad.com/l/dtczmd) · **Hosted MCP:** [Apify Store](https://apify.com/pabloian92/mcp-n8n-reliability-auditor)

Webhook DLQ Shield receives inbound webhooks, saves each unique event before delivery, and forwards the original body to your automation or CRM endpoint. If the destination is unavailable, the event remains in a durable SQLite dead-letter queue with exponential backoff and can be replayed. It is designed for lead-generation teams, agencies, and SaaS products that need an auditable bridge between event producers and revenue workflows.

## Quickstart

Set `TARGET_WEBHOOK_URL` in `.env.example` to your actual destination, then run:

```sh
cp .env.example .env
docker compose up --build
```

The API listens on port `8000`; interactive API documentation is at `/docs`. The Docker volume preserves the SQLite database across container restarts. For a local Python run, use Python 3.11 or newer, `python -m pip install -r requirements.txt`, and `uvicorn app.main:app --host 0.0.0.0 --port 8000` with `.env` present.

## Architecture

```mermaid
flowchart LR
    Producer[Webhook producer] -->|POST and optional HMAC| API[FastAPI intake]
    API -->|Atomic insert and dedupe| DB[(SQLite WAL event journal)]
    API -->|Immediate attempt| Target[CRM or automation endpoint]
    DB -->|Due events and expired leases| Worker[Replay worker]
    Worker -->|Retry with event ID| Target
    Target -->|Failure result| DB
    DB -->|Dead-letter transition| Alert[Slack-compatible or Telegram alert]
    Operator[Operator] -->|Inspect and replay| API
```

The journal is written before the first delivery attempt. `(source, idempotency key)` is unique; if the key is absent, SHA-256 of the raw request body is used. A repeated request returns the original event ID and does not forward again. Source is part of the deduplication scope. The target receives the original body and `Content-Type`, plus `X-Webhook-Source` and stable `X-Webhook-Event-Id` headers. Configure the target to deduplicate by event ID: a network failure after the target accepts a request can make a later retry deliver it again. This is the standard at-least-once delivery boundary.

SQLite uses WAL, full synchronous commits, and transactional claims. A delivery lease lets the worker recover an event after a process exits during delivery. Run one container or one Uvicorn worker against the SQLite file. For high throughput or multi-host operation, use a dedicated shared queue/database; `REDIS_URL` is reserved configuration and does not activate Redis in this version.

## API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/webhooks/{source}` | Persist and forward a webhook. Returns `202 {"status":"accepted","event_id":"..."}` for a new event, or `200 {"status":"duplicate_ignored","event_id":"..."}` for a duplicate. |
| `GET` | `/dlq?limit=100&offset=0` | List events in `pending_retry` or `dead_letter`, with retry time, attempts, and last error. |
| `POST` | `/dlq/replay?limit=100` | Immediately replay up to `limit` pending retry events. |
| `POST` | `/dlq/{event_id}/replay` | Immediately replay one failed event. A dead-letter event is given a fresh retry budget. |
| `GET` | `/stats` | Return `received`, `delivered`, `deduplicated`, `pending_retry`, and `dead_letter`. |
| `GET` | `/health` | Check API and SQLite availability. |

Example intake:

```sh
curl -X POST http://localhost:8000/webhooks/forms \
  -H 'Content-Type: application/json' \
  -H 'X-Idempotency-Key: lead-123' \
  -d '{"lead_id":"lead-123"}'
```

If `WEBHOOK_SECRET` is set, every intake request must include `X-Webhook-Signature: sha256=<hex digest>` (a HMAC-SHA256 of the exact raw request body). If `ADMIN_API_KEY` is set, all `/dlq` and `/stats` routes require `X-Admin-Api-Key`. Set both secrets and serve the API behind TLS for public deployments. The health route stays unauthenticated for container probes. Invalid signatures return `401`; oversized bodies return `413`.

`MAX_RETRIES` counts retries **after** the first delivery attempt. For example, `MAX_RETRIES=5` allows six total attempts before `dead_letter`. Backoff starts at `RETRY_BASE_SECONDS` and doubles each failed attempt, capped by `RETRY_MAX_SECONDS`. The worker interval, HTTP timeout, delivery lease, and payload cap are configurable in `.env.example`. Keep the delivery lease longer than the HTTP timeout.

`ALERT_WEBHOOK_URL` receives a Slack-compatible `{"text":"..."}` message when an event becomes dead-lettered. `TELEGRAM_BOT_TOKEN` plus `TELEGRAM_CHAT_ID` enables a Telegram message. Alert delivery errors are logged and never discard the failed event.

## Verification

```sh
python -m pytest -q
```

Tests cover intake, deduplication, failed delivery persistence, manual and worker replay, dead-letter exhaustion and alerting, HMAC verification, admin access, and stats.

## Packaged Blueprint & 72h Production Install

- **Ready-to-Deploy Bundle (`$99` Blueprint / `$499` Done-For-You 72h VPS Install):** [Get Webhook DLQ Shield on Gumroad](https://pablian.gumroad.com/l/dtczmd) — includes packaged source zip (`Webhook_DLQ_Shield_v1.zip`) and optional 72-hour wired installation for GoHighLevel, HubSpot, Stripe, or n8n pipelines with Telegram/Slack alerting.
