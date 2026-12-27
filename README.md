# Webhook DLQ Shield: Reliable Lead & Event Reconciliation Engine

Webhook DLQ Shield is an open-source FastAPI and SQLite WAL dead-letter queue gateway and replay API that prevents lost webhooks with HMAC-SHA256 verification and idempotent retries.

**For backend engineers, agencies, and SaaS teams that need an auditable buffer between webhook producers (Stripe, GoHighLevel, Shopify, n8n) and downstream workflows.**

- **Try free in 60 seconds (no signup, 100% browser-side):** [Interactive Webhook DLQ & Idempotency Lab](https://pabloian92.github.io/webhook-dlq-shield/?utm_source=github_readme&utm_medium=repo&utm_campaign=dlq_sprint14d)
- **Self-host free (MIT License):** 8 API endpoints, 27 automated pytest tests, Docker Compose ready
- **Need production rollout?** [Production Blueprint ($99) & 72h Done-For-You VPS Install ($499)](https://pablian.gumroad.com/l/dtczmd?utm_source=github_readme&utm_medium=repo&utm_campaign=dlq_sprint14d) | [Apify Live Endpoint Auditor MCP](https://apify.com/pabloian92/mcp-webhook-endpoint-auditor?utm_source=github_readme&utm_medium=repo&utm_campaign=dlq_sprint14d)

## Problem Statement
When a downstream CRM, n8n workflow, or API times out or returns `502`, unbuffered webhooks are dropped or retried blindly into duplicate records. Webhook DLQ Shield persists each inbound event to SQLite WAL before forwarding, detects duplicate deliveries and mutated-payload key reuse (`409 Conflict` via canonical JSON SHA-256), enforces fail-closed `ALLOWED_TARGET_HOSTS` SSRF checks, and replays failed deliveries with exponential backoff.

## Quickstart
Get started in under 60 seconds with Docker:
```sh
git clone https://github.com/PabloIan92/webhook-dlq-shield.git && cd webhook-dlq-shield
cp .env.example .env
docker compose up --build
```
The API listens on port `8000`; interactive API documentation is at `/docs`. Run the automated test suite (`27 tests`) with `pytest -q`.

## Input / Output Schema

### Intake Response (`POST /webhooks/{source}`)
```json
{
  "status": "accepted",
  "event_id": "lead-123"
}
```

### Queue Telemetry Response (`GET /stats`)
```json
{
  "received": 42,
  "delivered": 39,
  "deduplicated": 4,
  "pending_retry": 2,
  "dead_letter": 1
}
```

### Dead-Letter Listing (`GET /dlq?limit=100&offset=0`)
```json
{
  "events": [],
  "limit": 100,
  "offset": 0
}
```

## Trust & Privacy
Webhook DLQ Shield is an open-source (MIT License), locally executable solution that stores **zero credentials**. All data is stored in a local SQLite WAL database, ensuring your data remains private and secure.

## Comparison and Use Cases
| Feature | Webhook DLQ Shield | Direct Unbuffered Webhook | Managed Cloud Queue |
| --- | --- | --- | --- |
| Zero-loss lead and event reconciliation | Yes (SQLite WAL journal) | No (drops on 5xx/timeout) | Yes (vendor-hosted) |
| Idempotency & duplicate suppression | Yes (`X-Idempotency-Key` + SHA-256) | Manual | Paid tier |
| Open-source and self-hosted via Docker | Yes (MIT License) | N/A | No (proprietary SaaS) |
| Zero third-party credentials stored | Yes (local SQLite only) | N/A | No (external cloud keys) |

## FAQ and Troubleshooting
Q: How do I handle delivery failures?
A: Webhook DLQ Shield saves each unique event before delivery and forwards the original body to your automation or CRM endpoint. If the destination is unavailable, the event remains in a durable SQLite dead-letter queue with exponential backoff and can be replayed.
Q: How do I verify the integrity of my events?
A: Webhook DLQ Shield uses HMAC-SHA256 signatures to verify the integrity of your events. You can set `WEBHOOK_SECRET` to enable signature verification.
Q: How do I get started with Webhook DLQ Shield?
A: Watch the [55-second Whiteboard Architecture Explainer on YouTube](https://youtu.be/7KVsctaMQR4), test the [Free Client-Side Webhook DLQ & Idempotency Lab](https://pabloian92.github.io/webhook-dlq-shield/?utm_source=github_readme&utm_medium=repo&utm_campaign=dlq_sprint14d), run the open-source FastAPI service via Docker, or get the [Production Blueprint ($99) / 72h Done-For-You VPS Install ($499)](https://pablian.gumroad.com/l/dtczmd?utm_source=github_readme&utm_medium=repo&utm_campaign=dlq_sprint14d) on Gumroad.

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

## API
| Method | Path | Purpose |
|---|---|---|
| `POST` | `/webhooks/{source}` | Validate, persist, and forward a webhook. Returns `202 {"status":"accepted","event_id":"..."}` for a new event, `200 {"status":"duplicate_ignored","event_id":"..."}` for an identical duplicate (`Idempotency-Key` / `X-Idempotency-Key` or canonical JSON SHA-256), `409 Conflict` if the same idempotency key is reused with a mutated payload, or `413`/`415`/`422` (`rejected_validation` in DLQ) before forwarding if validation fails. |
| `GET` | `/dlq?limit=100&offset=0&status=...` | List events in `pending_retry`, `dead_letter`, or `rejected_validation`, with `idempotency_key`, `failure_category`, `validation_errors`, attempts, and last error. |
| `POST` | `/dlq/replay?limit=100` | Immediately replay up to `limit` pending retry events (`rejected_validation` events are never auto-forwarded; destination hosts checked fail-closed against `ALLOWED_TARGET_HOSTS`). |
| `POST` | `/dlq/{event_id}/replay` | Idempotently replay one failed event (returns `already_delivered` without duplicate upstream calls if already delivered; re-validates `rejected_validation` events before forwarding). |
| `GET` | `/traces?limit=100&offset=0` | Read-only structured traces (`trace_id`, `idempotency_key`, `source`, `status`, `validation_errors`, `latency_ms`, `attempt`, `http_status`, `created_at`) with sensitive headers redacted. |
| `GET` | `/dlq/{event_id}/traces` | List chronological execution and validation traces for a specific event. |
| `GET` | `/stats` | Return `received`, `delivered`, `deduplicated`, `pending_retry`, and `dead_letter` from one explicit `BEGIN` SQLite WAL read transaction (supports `?include_validation=true`, `?include_by_source=true`, `?include_reconciliation=true`). Always emits response header `X-Reconciliation-Unmatched-Delta` using sign convention `total_events - (delivered + pending_retry + dead_letter + rejected_validation)` (`0` when balanced; negative allowed if corruption/over-accounting occurs). |
| `GET` | `/reconcile/ids` | Return bounded `intake_ids`, `delivered_ids`, and `unprocessed_ids` from a single WAL snapshot for a capped window (max 7 days, `edge_slack_seconds=7200` default) with `(created_at, rowid)` keyset cursor pagination (`cursor` requires explicit pinned `since` and `until`; wider windows or malformed cursors return `422`). |
| `GET` | `/health` | Check API and SQLite availability. |

Example intake:
```sh
curl -X POST http://localhost:8000/webhooks/forms \
  -H 'Content-Type: application/json' \
  -H 'X-Idempotency-Key: lead-123' \
  -d '{"lead_id":"lead-123"}'
```
