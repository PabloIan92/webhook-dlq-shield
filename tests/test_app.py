import hashlib
import hmac
import os
import time

os.environ.setdefault("TARGET_WEBHOOK_URL", "https://target.example/webhook")

import httpx
from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.main import create_app


@pytest.fixture
def factory(tmp_path):
    def make(handler, **overrides):
        options = dict(target_webhook_url="https://target.example/webhook",
                       database_path=str(tmp_path / "events.sqlite3"),
                       worker_interval_seconds=3600, retry_base_seconds=60,
                       delivery_timeout_seconds=1, delivery_lease_seconds=3)
        options.update(overrides)
        app = create_app(Settings(**options), transport=httpx.MockTransport(handler))
        return app
    return make


def test_intake_deduplication_and_stats(factory):
    calls = []

    def target(request):
        calls.append(request)
        return httpx.Response(204)

    app = factory(target)
    with TestClient(app) as client:
        first = client.post("/webhooks/crm", content=b'{"lead":1}',
                            headers={"Content-Type": "application/json"})
        duplicate = client.post("/webhooks/crm", content=b'{"lead":1}')
        assert first.status_code == 202
        assert first.json()["status"] == "accepted"
        assert duplicate.status_code == 200
        assert duplicate.json() == {"status": "duplicate_ignored", "event_id": first.json()["event_id"]}
        assert len(calls) == 1
        assert calls[0].content == b'{"lead":1}'
        assert calls[0].headers["x-webhook-source"] == "crm"
        assert calls[0].headers["x-webhook-event-id"] == first.json()["event_id"]
        assert client.get("/stats").json() == {
            "received": 1, "delivered": 1, "deduplicated": 1,
            "pending_retry": 0, "dead_letter": 0,
        }
        assert client.get("/health").json() == {"status": "ok"}


def test_explicit_key_is_scoped_by_source(factory):
    app = factory(lambda request: httpx.Response(200))
    with TestClient(app) as client:
        headers = {"X-Idempotency-Key": "lead-123"}
        assert client.post("/webhooks/a", content=b"one", headers=headers).status_code == 202
        assert client.post("/webhooks/a", content=b"one", headers=headers).json()["status"] == "duplicate_ignored"
        conflict = client.post("/webhooks/a", content=b"two", headers=headers)
        assert conflict.status_code == 409
        assert conflict.json()["status"] == "idempotency_conflict"
        assert client.post("/webhooks/b", content=b"one", headers=headers).status_code == 202
        assert client.get("/stats").json()["received"] == 2


def test_failure_persists_and_manual_replay_recovers(factory):
    responses = [503, 200]
    app = factory(lambda request: httpx.Response(responses.pop(0)))
    with TestClient(app) as client:
        event_id = client.post("/webhooks/forms", content=b"payload").json()["event_id"]
        failed = client.get("/dlq").json()["events"]
        assert len(failed) == 1
        assert failed[0]["id"] == event_id
        assert failed[0]["status"] == "pending_retry"
        assert failed[0]["attempts"] == 1
        assert failed[0]["next_retry_at"] > time.time()
        assert "503" in failed[0]["last_error"]
        response = client.post(f"/dlq/{event_id}/replay")
        assert response.json()["status"] == "delivered"
        assert client.get("/dlq").json()["events"] == []
        assert client.get("/stats").json()["delivered"] == 1


def test_worker_replays_due_event(factory):
    responses = [500, 200]
    app = factory(lambda request: httpx.Response(responses.pop(0)))
    with TestClient(app) as client:
        event_id = client.post("/webhooks/ads", content=b"lead").json()["event_id"]
        with app.state.storage.connect() as db:
            db.execute("UPDATE events SET next_retry_at=? WHERE id=?", (time.time() - 1, event_id))
        assert client.portal.call(app.state.worker.run_once) is True
        assert app.state.storage.get_event(event_id)["status"] == "delivered"


def test_bulk_replay_and_dead_letter_alert_and_reset(factory):
    calls = []

    def target(request):
        calls.append(str(request.url))
        if str(request.url).endswith("/alert"):
            return httpx.Response(200)
        return httpx.Response(500 if len([x for x in calls if x.endswith("/webhook")]) <= 2 else 200)

    app = factory(target, max_retries=1, alert_webhook_url="https://alerts.example/alert")
    with TestClient(app) as client:
        event_id = client.post("/webhooks/checkout", content=b"order").json()["event_id"]
        assert client.get("/stats").json()["pending_retry"] == 1
        bulk = client.post("/dlq/replay").json()
        assert bulk["replayed"] == 1
        assert bulk["results"][0]["status"] == "dead_letter"
        assert client.get("/stats").json()["dead_letter"] == 1
        assert calls.count("https://alerts.example/alert") == 1
        assert client.post("/dlq/replay").json()["replayed"] == 0
        assert client.post(f"/dlq/{event_id}/replay").json()["status"] == "delivered"
        assert app.state.storage.get_event(event_id)["attempts"] == 1


def test_signature_and_admin_auth(factory):
    app = factory(lambda request: httpx.Response(200), webhook_secret="secret", admin_api_key="admin")
    payload = b'{"id":42}'
    valid = "sha256=" + hmac.new(b"secret", payload, hashlib.sha256).hexdigest()
    with TestClient(app) as client:
        assert client.post("/webhooks/source", content=payload).status_code == 401
        assert client.post("/webhooks/source", content=payload,
                           headers={"X-Webhook-Signature": "sha256=bad"}).status_code == 401
        assert client.post("/webhooks/source", content=payload,
                           headers={"X-Webhook-Signature": valid}).status_code == 202
        assert client.get("/stats").status_code == 401
        assert client.get("/dlq", headers={"X-Admin-Api-Key": "admin"}).status_code == 200
        assert client.get("/stats", headers={"X-Admin-Api-Key": "admin"}).json()["received"] == 1


def test_timeout_and_payload_limit(factory):
    def timeout(request):
        raise httpx.ConnectError("unreachable", request=request)

    app = factory(timeout, max_payload_bytes=4)
    with TestClient(app) as client:
        assert client.post("/webhooks/x", content=b"12345").status_code == 413
        assert client.post("/webhooks/x", content=b"1234").status_code == 202
        assert client.get("/dlq").json()["events"][0]["status"] == "pending_retry"
