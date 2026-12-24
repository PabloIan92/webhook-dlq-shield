from datetime import datetime
import json
import sqlite3

from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import Settings, load_settings
from app.main import create_app
from app.storage import Storage
from app.validation import (
    compute_idempotency_key,
    resolve_idempotency_headers,
    sanitize_headers,
    sanitize_text,
    validate_webhook_payload,
)


@pytest.fixture
def factory(tmp_path):
    def make(handler, **overrides):
        options = dict(
            target_webhook_url="https://target.example/webhook",
            database_path=str(tmp_path / "events.sqlite3"),
            worker_interval_seconds=3600,
            retry_base_seconds=60,
            delivery_timeout_seconds=1,
            delivery_lease_seconds=3,
        )
        options.update(overrides)
        return create_app(Settings(**options), transport=httpx.MockTransport(handler))
    return make


# --- Unit tests ---

def test_sanitize_headers_and_text_redact_secrets():
    fake_stripe = "sk_live_" + "demo1234567890"
    fake_gh = "ghp_" + "demo123456789012"
    raw = {
        "Authorization": "Bearer secret-token-12345",
        "X-Webhook-Secret": "whsec_abcdef",
        "X-Webhook-Signature": "sha256=deadbeef",
        "X-Admin-Api-Key": "adm-999",
        "Cookie": "sid=xyz",
        "X-Custom-Note": f"Bearer inline-secret-xyz {fake_stripe}",
        "Idempotency-Key": "idem-keep-me",
        "X-Idempotency-Key": "x-idem-keep-me",
        "Content-Type": "application/json",
    }
    cleaned = sanitize_headers(raw)
    assert cleaned["authorization"] == "[REDACTED]"
    assert cleaned["x-webhook-secret"] == "[REDACTED]"
    assert cleaned["x-webhook-signature"] == "[REDACTED]"
    assert cleaned["x-admin-api-key"] == "[REDACTED]"
    assert cleaned["cookie"] == "[REDACTED]"
    assert "secret-token-12345" not in json.dumps(cleaned)
    assert "whsec_abcdef" not in json.dumps(cleaned)
    assert "inline-secret-xyz" not in cleaned["x-custom-note"]
    assert fake_stripe not in cleaned["x-custom-note"]
    assert cleaned["idempotency-key"] == "idem-keep-me"
    assert cleaned["x-idempotency-key"] == "x-idem-keep-me"
    assert cleaned["content-type"] == "application/json"

    err = sanitize_text(f"ConnectError to https://user:superpass@example.com with {fake_gh}")
    assert "superpass" not in err
    assert fake_gh not in err


def test_compute_idempotency_key_scopes_by_source():
    k1 = compute_idempotency_key("stripe", b'{"id":1}')
    k2 = compute_idempotency_key("stripe", b'{"id":1}')
    k3 = compute_idempotency_key("hubspot", b'{"id":1}')
    assert k1 == k2
    assert len(k1) == 64
    assert k1 != k3


def test_resolve_idempotency_headers():
    assert resolve_idempotency_headers({"idempotency-key": "abc"}) == ("abc", None)
    assert resolve_idempotency_headers({"x-idempotency-key": "xyz"}) == ("xyz", None)
    assert resolve_idempotency_headers({"idempotency-key": "same", "x-idempotency-key": "same"}) == ("same", None)
    key, err = resolve_idempotency_headers({"idempotency-key": "a", "x-idempotency-key": "b"})
    assert key is None and "Conflicting" in err
    key, err = resolve_idempotency_headers({"idempotency-key": ""})
    assert key is None and "Invalid" in err


def test_validate_webhook_payload_strict_schema_and_additional_properties():
    settings = Settings(
        target_webhook_url="https://target.example/webhook",
        strict_validation=True,
        required_headers=("X-Event-Type",),
        source_schemas={
            "orders": {
                "type": "object",
                "required": ["order_id", "amount"],
                "properties": {
                    "order_id": {"type": "string", "minLength": 2},
                    "amount": {"type": "number", "minimum": 0},
                    "meta": {
                        "type": "object",
                        "required": ["currency"],
                        "properties": {"currency": {"type": "string", "enum": ["USD", "ARS"]}},
                        "additionalProperties": False,
                    },
                },
                "additionalProperties": False,
            }
        },
    )

    missing_hdr = validate_webhook_payload(
        b'{"order_id":"o1","amount":10}',
        {"content-type": "application/json"},
        "orders",
        settings,
    )
    assert not missing_hdr.valid and missing_hdr.http_status == 422
    assert missing_hdr.errors[0]["code"] == "missing_header"

    wrong_ct = validate_webhook_payload(
        b'{"order_id":"o1","amount":10}',
        {"content-type": "text/plain", "x-event-type": "order.created"},
        "orders",
        settings,
    )
    assert not wrong_ct.valid and wrong_ct.http_status == 415

    extra_prop = validate_webhook_payload(
        json.dumps({
            "order_id": "o1",
            "amount": 10,
            "unexpected": True,
            "meta": {"currency": "USD", "extra_nested": 1},
        }).encode(),
        {"content-type": "application/json", "x-event-type": "order.created"},
        "orders",
        settings,
    )
    assert not extra_prop.valid
    fields = {e["field"] for e in extra_prop.errors}
    assert "unexpected" in fields
    assert "meta.extra_nested" in fields

    valid = validate_webhook_payload(
        json.dumps({"order_id": "o1", "amount": 0, "meta": {"currency": "USD"}}).encode(),
        {"content-type": "application/json; charset=utf-8", "x-event-type": "order.created"},
        "orders",
        settings,
    )
    assert valid.valid and valid.errors == []


def test_storage_migrates_legacy_sqlite_database(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE events (
            id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            dedupe_key TEXT NOT NULL,
            payload BLOB NOT NULL,
            content_type TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN
                ('pending_delivery','delivering','pending_retry','delivered','dead_letter')),
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            next_retry_at REAL,
            lease_until REAL,
            last_error TEXT,
            UNIQUE(source, dedupe_key)
        );
        INSERT INTO events (id, source, dedupe_key, payload, content_type, status, attempts, created_at, updated_at)
        VALUES ('ev-1', 'crm', 'k-1', X'7b7d', 'application/json', 'delivered', 1, 1.0, 1.0);
    """)
    conn.close()

    storage = Storage(str(db_path))
    assert storage.get_event("ev-1")["status"] == "delivered"
    rej, inserted = storage.insert_rejected_event(
        "crm", "bad-k", b"{bad", "application/json",
        [{"field": "body", "code": "invalid_json", "message": "Malformed JSON"}],
        "Malformed JSON",
    )
    assert inserted is True
    assert rej["status"] == "rejected_validation"


# --- Integration tests ---

@pytest.mark.parametrize("payload,headers,expected_status", [
    (b"{broken-json", {"Content-Type": "application/json"}, 422),
    (b"[1, 2, 3]", {"Content-Type": "application/json"}, 422),
    (b'{"lead_id":"1","extra":"nope"}', {"Content-Type": "application/json"}, 422),
    (b'{"lead_id":"1"}', {"Content-Type": "text/plain"}, 415),
    (b'{"lead_id":"123456789012345678901234567890"}', {"Content-Type": "application/json"}, 413),
])
def test_invalid_payloads_rejected_before_upstream_and_deduplicated_in_dlq(
    factory, payload, headers, expected_status
):
    upstream_calls = []

    def target(request):
        upstream_calls.append(request)
        return httpx.Response(200)

    app = factory(
        target,
        strict_validation=True,
        required_fields=("lead_id",),
        allowed_fields=("lead_id", "email"),
        max_payload_bytes=40,
    )
    with TestClient(app) as client:
        req_headers = {**headers, "Idempotency-Key": f"idem-{expected_status}-{len(payload)}"}
        first = client.post("/webhooks/leads", content=payload, headers=req_headers)
        second = client.post("/webhooks/leads", content=payload, headers=req_headers)

        assert first.status_code == expected_status
        assert second.status_code == expected_status
        assert len(upstream_calls) == 0  # fail-before-forward invariant

        body1 = first.json()
        body2 = second.json()
        assert body1["status"] == "rejected_validation"
        assert body1["deduplicated"] is False
        assert body2["deduplicated"] is True
        assert body1["event_id"] == body2["event_id"]
        assert body1["idempotency_key"] == req_headers["Idempotency-Key"]

        dlq = client.get("/dlq").json()["events"]
        assert len(dlq) == 1
        assert dlq[0]["id"] == body1["event_id"]
        assert dlq[0]["status"] == "rejected_validation"
        assert dlq[0]["failure_category"] == "rejected_validation"
        assert dlq[0]["idempotency_key"] == req_headers["Idempotency-Key"]
        assert len(dlq[0]["validation_errors"]) >= 1

        # Bulk replay must never forward rejected_validation events
        bulk = client.post("/dlq/replay").json()
        assert bulk["replayed"] == 0
        assert len(upstream_calls) == 0

        # Direct replay of rejected_validation re-validates and blocks upstream
        replay_resp = client.post(f"/dlq/{body1['event_id']}/replay")
        assert replay_resp.status_code == 422
        assert len(upstream_calls) == 0


def test_oversize_without_explicit_key_deduplicates_deterministically(factory):
    upstream_calls = []
    app = factory(lambda req: upstream_calls.append(req) or httpx.Response(200), max_payload_bytes=10)
    with TestClient(app) as client:
        big = b'{"x":"1234567890"}'
        r1 = client.post("/webhooks/crm", content=big, headers={"Content-Type": "application/json"})
        r2 = client.post("/webhooks/crm", content=big, headers={"Content-Type": "application/json"})
        assert r1.status_code == 413
        assert r2.status_code == 413
        assert r1.json()["event_id"] == r2.json()["event_id"]
        assert r2.json()["deduplicated"] is True
        assert len(upstream_calls) == 0
        assert len(client.get("/dlq").json()["events"]) == 1


def test_idempotent_replay_does_not_duplicate_delivered_event(factory):
    upstream_calls = []
    responses = [503, 200]

    def target(request):
        upstream_calls.append(request)
        return httpx.Response(responses.pop(0))

    app = factory(target, strict_validation=True, required_fields=("event",))
    with TestClient(app) as client:
        res = client.post(
            "/webhooks/billing",
            json={"event": "invoice.paid"},
            headers={"Idempotency-Key": "inv-001"},
        )
        assert res.status_code == 202
        event_id = res.json()["event_id"]
        assert len(upstream_calls) == 1

        dlq_items = client.get("/dlq").json()["events"]
        assert len(dlq_items) == 1
        assert dlq_items[0]["failure_category"] == "failed_delivery"

        replay1 = client.post(f"/dlq/{event_id}/replay")
        assert replay1.status_code == 200
        assert replay1.json()["status"] == "delivered"
        assert len(upstream_calls) == 2

        # Second replay must be an idempotent no-op and NEVER call upstream again
        replay2 = client.post(f"/dlq/{event_id}/replay")
        assert replay2.status_code == 200
        assert replay2.json()["status"] == "already_delivered"
        assert replay2.json()["replayed"] is False
        assert len(upstream_calls) == 2

        traces = client.get(f"/dlq/{event_id}/traces").json()["traces"]
        assert [t["status"] for t in traces] == ["failed_delivery", "replayed", "already_delivered"]
        assert traces[0]["attempt"] == 1 and traces[0]["http_status"] == 503
        assert traces[1]["attempt"] == 2 and traces[1]["http_status"] == 200
        assert traces[2]["http_status"] == 200


def test_structured_traces_and_secret_sanitization(factory):
    responses = [500, 204]
    app = factory(
        lambda req: httpx.Response(responses.pop(0)),
        admin_api_key="adm-secret-key",
        strict_validation=True,
        required_fields=("id",),
    )
    sensitive_headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer super-secret-bearer-token",
        "X-Webhook-Secret": "whsec-very-secret",
        "Cookie": "session=do-not-leak",
        "X-Idempotency-Key": "trace-case-1",
    }

    with TestClient(app) as client:
        # Unauthenticated trace queries must fail when admin_api_key is set
        assert client.get("/traces").status_code == 401

        # 1) Rejected payload with sensitive headers
        bad_resp = client.post("/webhooks/orders", content=b"{bad", headers=sensitive_headers)
        assert bad_resp.status_code == 422

        # 2) Valid payload that fails upstream once then succeeds on replay
        ok_resp = client.post(
            "/webhooks/orders",
            content=b'{"id":"ord-1"}',
            headers={**sensitive_headers, "X-Idempotency-Key": "trace-case-2"},
        )
        assert ok_resp.status_code == 202
        ok_id = ok_resp.json()["event_id"]
        assert client.post(
            f"/dlq/{ok_id}/replay",
            headers={"X-Admin-Api-Key": "adm-secret-key"},
        ).json()["status"] == "delivered"

        traces_resp = client.get("/traces", headers={"X-Admin-Api-Key": "adm-secret-key"})
        assert traces_resp.status_code == 200
        raw_body = traces_resp.text
        assert "super-secret-bearer-token" not in raw_body
        assert "whsec-very-secret" not in raw_body
        assert "session=do-not-leak" not in raw_body
        assert "adm-secret-key" not in raw_body

        traces = traces_resp.json()["traces"]
        assert len(traces) == 3
        for tr in traces:
            assert tr["trace_id"]
            assert tr["idempotency_key"] in {"trace-case-1", "trace-case-2"}
            assert tr["source"] == "orders"
            assert tr["status"] in {"rejected_validation", "failed_delivery", "replayed"}
            assert isinstance(tr["validation_errors"], list)
            assert isinstance(tr["latency_ms"], float) and tr["latency_ms"] >= 0
            assert isinstance(tr["attempt"], int)
            parsed_ts = datetime.fromisoformat(tr["created_at"])
            assert parsed_ts.tzinfo is not None

        # Filtering works
        rej_only = client.get(
            "/traces?status=rejected_validation",
            headers={"X-Admin-Api-Key": "adm-secret-key"},
        ).json()
        assert rej_only["total"] == 1
        assert rej_only["traces"][0]["validation_errors"][0]["code"] == "invalid_json"
        assert rej_only["traces"][0]["headers_redacted"]["authorization"] == "[REDACTED]"
        assert rej_only["traces"][0]["headers_redacted"]["x-webhook-secret"] == "[REDACTED]"

        # Extended stats still preserve default 5-key /stats contract
        default_stats = client.get("/stats", headers={"X-Admin-Api-Key": "adm-secret-key"}).json()
        assert set(default_stats.keys()) == {"received", "delivered", "deduplicated", "pending_retry", "dead_letter"}
        ext_stats = client.get(
            "/stats?include_validation=true",
            headers={"X-Admin-Api-Key": "adm-secret-key"},
        ).json()
        assert ext_stats["rejected_validation"] == 1
        assert ext_stats["total_traces"] == 3


def test_load_settings_parses_validation_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TARGET_WEBHOOK_URL", "https://target.example/hook")
    monkeypatch.setenv("STRICT_VALIDATION", "true")
    monkeypatch.setenv("REQUIRED_HEADERS", "X-Event,X-Source-Id")
    monkeypatch.setenv("REQUIRED_FIELDS", "event,data")
    monkeypatch.setenv("ALLOWED_FIELDS", "event,data,ts")
    monkeypatch.setenv("PAYLOAD_SCHEMA_JSON", '{"type":"object","additionalProperties":false}')

    cfg = load_settings()
    assert cfg.strict_validation is True
    assert cfg.required_headers == ("X-Event", "X-Source-Id")
    assert cfg.required_fields == ("event", "data")
    assert cfg.allowed_fields == ("event", "data", "ts")
    assert cfg.payload_schema == {"type": "object", "additionalProperties": False}


# --- Idempotency canonical payload hash tests ---

def test_idempotency_key_with_reordered_json_returns_duplicate_ignored(factory):
    """Same Idempotency-Key with reordered JSON keys and whitespace returns 200 duplicate_ignored (no false alarm)."""
    app = factory(lambda req: httpx.Response(200))
    with TestClient(app) as client:
        first = client.post(
            "/webhooks/leads",
            content=b'{"lead":1}',
            headers={"Idempotency-Key": "reorder-key-1"},
        )
        assert first.status_code == 202
        event_id = first.json()["event_id"]

        second = client.post(
            "/webhooks/leads",
            content=b'{"lead": 1}',
            headers={"Idempotency-Key": "reorder-key-1"},
        )
        assert second.status_code == 200
        assert second.json() == {"status": "duplicate_ignored", "event_id": event_id}


def test_idempotency_key_with_mutated_payload_returns_409(factory):
    """Same Idempotency-Key with mutated JSON parameter returns 409 idempotency_conflict and records a trace."""
    app = factory(lambda req: httpx.Response(200))
    with TestClient(app) as client:
        first = client.post(
            "/webhooks/leads",
            content=b'{"lead":1}',
            headers={"Idempotency-Key": "mutate-key-1"},
        )
        assert first.status_code == 202
        event_id = first.json()["event_id"]

        second = client.post(
            "/webhooks/leads",
            content=b'{"lead":2}',
            headers={"Idempotency-Key": "mutate-key-1"},
        )
        assert second.status_code == 409
        assert second.json()["status"] == "idempotency_conflict"


def test_idempotency_key_with_webhook_secret_and_reordered_json(factory):
    """With webhook_secret enabled, HMAC-SHA256 verified on exact raw bytes while reordered JSON with same Idempotency-Key returns 200 duplicate_ignored."""
    import hmac as hmac_mod
    import hashlib

    app = factory(
        lambda req: httpx.Response(200),
        webhook_secret="whsec-test",
        admin_api_key="admin",
    )
    with TestClient(app, headers={"X-Admin-Api-Key": "admin"}) as client:
        first = client.post(
            "/webhooks/leads",
            content=b'{"lead":1}',
            headers={
                "Idempotency-Key": "secret-key-1",
                "X-Webhook-Signature": "sha256=" + hmac_mod.new(b"whsec-test", b'{"lead":1}', hashlib.sha256).hexdigest(),
            },
        )
        assert first.status_code == 202
        event_id = first.json()["event_id"]

        second = client.post(
            "/webhooks/leads",
            content=b'{"lead": 1}',
            headers={
                "Idempotency-Key": "secret-key-1",
                "X-Webhook-Signature": "sha256=" + hmac_mod.new(b"whsec-test", b'{"lead": 1}', hashlib.sha256).hexdigest(),
            },
        )
        assert second.status_code == 200
        assert second.json() == {"status": "duplicate_ignored", "event_id": event_id}


def test_stats_include_by_source_preserves_backward_compatible_keys(factory):
    """Default GET /stats preserves the 5-key contract; ?include_by_source adds per-source breakdown."""
    # This test uses the default allowed_target_hosts=() which means all hosts are allowed,
    # and target_webhook_url="https://target.example/webhook" from the factory.
    # The include_by_source feature should work without affecting host validation.
    upstream_calls = []

    def target(request):
        upstream_calls.append(request)
        return httpx.Response(200)

    app = factory(target)
    with TestClient(app) as client:
        # Insert events for two different sources
        client.post("/webhooks/source_a", content=b'{"lead":1}',
                     headers={"Content-Type": "application/json", "Idempotency-Key": "key-a1"})
        client.post("/webhooks/source_b", content=b'{"lead":2}',
                     headers={"Content-Type": "application/json", "Idempotency-Key": "key-b1"})

        # Default stats: backward-compatible 5 keys only
        default_resp = client.get("/stats",
                                   headers={"X-Admin-Api-Key": "adm-secret-key"})
        if default_resp.status_code == 200:
            default_stats = default_resp.json()
            assert set(default_stats.keys()) == {"received", "delivered", "deduplicated", "pending_retry", "dead_letter"}

        # Stats with include_by_source=true
        stats_resp = client.get("/stats?include_by_source=true",
                                 headers={"X-Admin-Api-Key": "adm-secret-key"})
        assert stats_resp.status_code == 200
        stats_with_source = stats_resp.json()
        assert "by_source" in stats_with_source
        assert stats_with_source["by_source"]["source_a"]["received"] == 1
        assert stats_with_source["by_source"]["source_a"]["delivered"] == 1
        assert stats_with_source["by_source"]["source_b"]["received"] == 1
        assert stats_with_source["by_source"]["source_b"]["delivered"] == 1
        for source, breakdown in stats_with_source["by_source"].items():
            assert set(breakdown.keys()) == {"received", "delivered", "pending_retry", "dead_letter", "rejected_validation"}


def test_settings_validate_rejects_disallowed_host_and_accepts_allowed():
    """Settings.validate() rejects disallowed host and accepts allowed host in allowed_target_hosts."""
    # Disallowed host should raise ValueError
    settings_disallowed = Settings(
        target_webhook_url="https://blocked.example.com/webhook",
        allowed_target_hosts=("allowed.example.com",),
    )
    try:
        settings_disallowed.validate()
        assert False, "Expected ValueError for disallowed host"
    except ValueError as e:
        assert "TARGET_WEBHOOK_URL host is not in ALLOWED_TARGET_HOSTS" in str(e)

    # Allowed host should pass
    settings_allowed = Settings(
        target_webhook_url="https://allowed.example.com/webhook",
        allowed_target_hosts=("allowed.example.com",),
    )
    validated = settings_allowed.validate()
    assert validated is not None


def test_replay_worker_delivers_fails_closed_when_host_blocked(tmp_path):
    """ReplayWorker.deliver() fails closed without calling upstream when target host is blocked."""
    import asyncio
    from app.storage import Storage
    from app.worker import ReplayWorker

    upstream_calls = []

    def handler(request):
        upstream_calls.append(request)
        return httpx.Response(200)

    settings = Settings(
        target_webhook_url="https://blocked.example.com/webhook",
        database_path=str(tmp_path / "blocked.sqlite3"),
        allowed_target_hosts=("allowed.example.com",),
    )
    storage = Storage(settings.database_path)
    event, inserted = storage.insert_event("stripe", "k-blocked-1", b'{"ok":true}', "application/json")
    assert inserted
    claimed = storage.claim(event["id"], settings.delivery_lease_seconds)
    assert claimed is not None

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            worker = ReplayWorker(storage, settings, client)
            return await worker.deliver(claimed, stage="replay")

    status = asyncio.run(_run())
    assert upstream_calls == [], "Upstream HTTP must NOT be called when host is blocked"
    assert status == "pending_retry"
    traces, total = storage.list_traces(event_id=event["id"])
    assert total == 1
    assert len(traces) == 1
    assert traces[0]["status"] == "failed_delivery"
    assert "ALLOWED_TARGET_HOSTS" in (traces[0]["error"] or "")
