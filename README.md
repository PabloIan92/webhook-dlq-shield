# Webhook DLQ Shield: Zero-Loss Lead & Event Reconciliation Engine
**For lead-generation teams, agencies, and SaaS products seeking auditable bridges between event producers and revenue workflows.**

Try the Free Client-Side Webhook DLQ & Idempotency Reliability Lab: [https://pabloian92.github.io/webhook-dlq-shield/](https://pabloian92.github.io/webhook-dlq-shield/)
**Production Blueprint ($99) / Done-For-You 72h VPS Install ($499):** [Get Webhook DLQ Shield on Gumroad](https://pablian.gumroad.com/l/dtczmd)
**Start now with a frictionless CTA:** [Deploy Webhook DLQ Shield](https://pablian.gumroad.com/l/dtczmd)

## Problem Statement
Webhook delivery failures can result in lost leads and revenue. Webhook DLQ Shield ensures zero-loss lead and event reconciliation by receiving inbound webhooks, saving each unique event before delivery, and forwarding the original body to your automation or CRM endpoint.

## Quickstart
Set `TARGET_WEBHOOK_URL` in `.env.example` to your actual destination, then run:
```sh
cp .env.example .env
docker compose up --build
```
The API listens on port `8000`; interactive API documentation is at `/docs`.

## Concrete JSON Output Sample
```json
{
  "status": "accepted",
  "event_id": "lead-123"
}
```

## Trust & Privacy
Webhook DLQ Shield is an open-source, locally executable solution that stores **zero credentials**. All data is stored in a local SQLite database, ensuring your data remains private and secure.

## Comparison and Use Cases
| Feature | Webhook DLQ Shield | Other Solutions |
| --- | --- | --- |
| Zero-loss lead and event reconciliation | | |
| Auditable bridge between event producers and revenue workflows | | |
| Open-source and locally executable | | |
| Zero credentials stored | | |

## FAQ and Troubleshooting
Q: How do I handle delivery failures?
A: Webhook DLQ Shield saves each unique event before delivery and forwards the original body to your automation or CRM endpoint. If the destination is unavailable, the event remains in a durable SQLite dead-letter queue with exponential backoff and can be replayed.
Q: How do I verify the integrity of my events?
A: Webhook DLQ Shield uses HMAC-SHA256 signatures to verify the integrity of your events. You can set `WEBHOOK_SECRET` to enable signature verification.
Q: How do I get started with Webhook DLQ Shield?
A: Try the Free Client-Side Webhook DLQ & Idempotency Reliability Lab, or deploy the Production Blueprint ($99) / Done-For-You 72h VPS Install ($499) on Gumroad.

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
