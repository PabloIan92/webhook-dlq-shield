import time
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


# --- RFC 8785 (JCS) canonicalization, volatile fields & redirect hardening tests ---

def test_jcs_number_normalization_and_bom_parity(factory):
    """Cross-language numeric parity (1.0 vs 1 vs 1e0) and UTF-8 BOM stripping avoid false 409s."""
    app = factory(lambda req: httpx.Response(200))
    with TestClient(app) as client:
        r1 = client.post(
            "/webhooks/billing",
            content=b'{"amount": 1.0, "zero": -0.0, "hundred": 1e2}',
            headers={"Idempotency-Key": "jcs-num-1", "Content-Type": "application/json"},
        )
        assert r1.status_code == 202
        event_id = r1.json()["event_id"]

        r2 = client.post(
            "/webhooks/billing",
            content=b'\xef\xbb\xbf{"hundred":100,"zero":0,"amount":1}',
            headers={"Idempotency-Key": "jcs-num-1", "Content-Type": "application/json"},
        )
        assert r2.status_code == 200
        assert r2.json() == {"status": "duplicate_ignored", "event_id": event_id}


def test_jcs_utf16_key_order_non_bmp():
    """RFC 8785 Section 3.2.3: U+1F600 (surrogate 0xD83D 0xDE00) sorts BEFORE U+E000."""
    from app.validation import canonicalize_json_jcs

    # In Unicode code-point order, \ue000 (57344) < \U0001f600 (128512).
    # In UTF-16 code-unit order (RFC 8785), \U0001f600 (0xD83D) < \ue000 (0xE000).
    out = canonicalize_json_jcs({"\ue000": 1, "\U0001f600": 2})
    assert out == '{"\U0001f600":2,"\ue000":1}'


def test_nan_and_infinity_rejected_at_intake(factory):
    """Non-standard JSON constants (NaN/Infinity) are rejected with 422 instead of silently hashed."""
    app = factory(lambda req: httpx.Response(200), strict_validation=True)
    with TestClient(app) as client:
        for bad in (b'{"amount": NaN}', b'{"amount": Infinity}', b'{"amount": -Infinity}'):
            resp = client.post(
                "/webhooks/billing",
                content=bad,
                headers={"Content-Type": "application/json"},
            )
            assert resp.status_code == 422
            assert resp.json()["errors"][0]["code"] == "invalid_json"


def test_idempotency_ignore_fields_and_409_hash_prefixes(factory):
    """Volatile transport fields configured via IDEMPOTENCY_IGNORE_FIELDS don't cause false 409; real drift returns hash prefixes."""
    app = factory(
        lambda req: httpx.Response(200),
        idempotency_ignore_fields=("attempt", "sent_at"),
    )
    with TestClient(app) as client:
        r1 = client.post(
            "/webhooks/crm",
            content=b'{"lead_id":"L1","amount":50,"attempt":1,"sent_at":"2026-12-25T01:00:00Z"}',
            headers={"Idempotency-Key": "transport-1"},
        )
        assert r1.status_code == 202
        event_id = r1.json()["event_id"]

        # Retry with incremented attempt & sent_at -> true duplicate (200)
        r2 = client.post(
            "/webhooks/crm",
            content=b'{"lead_id":"L1","amount":50.0,"attempt":2,"sent_at":"2026-12-25T01:02:00Z"}',
            headers={"Idempotency-Key": "transport-1"},
        )
        assert r2.status_code == 200
        assert r2.json() == {"status": "duplicate_ignored", "event_id": event_id}

        # Mutated amount -> 409 with stored_hash_prefix & incoming_hash_prefix
        r3 = client.post(
            "/webhooks/crm",
            content=b'{"lead_id":"L1","amount":99,"attempt":3,"sent_at":"2026-12-25T01:05:00Z"}',
            headers={"Idempotency-Key": "transport-1"},
        )
        assert r3.status_code == 409
        body = r3.json()
        assert body["status"] == "idempotency_conflict"
        assert len(body["stored_hash_prefix"]) == 12
        assert len(body["incoming_hash_prefix"]) == 12
        assert body["stored_hash_prefix"] != body["incoming_hash_prefix"]


def test_headerless_retry_dedupes_across_reordered_json(factory):
    """When Idempotency-Key is absent, canonical hash fallback still dedupes equivalent JSON retries."""
    app = factory(lambda req: httpx.Response(200))
    with TestClient(app) as client:
        r1 = client.post("/webhooks/crm", content=b'{"a":1.0,"b":2}')
        r2 = client.post("/webhooks/crm", content=b'{"b": 2, "a": 1}')
        assert r1.status_code == 202
        assert r2.status_code == 200
        assert r2.json()["event_id"] == r1.json()["event_id"]


def test_replay_worker_does_not_follow_302_redirects(tmp_path):
    """ReplayWorker treats HTTP 302 as failed delivery and never follows redirects to unapproved hosts."""
    import asyncio
    from app.storage import Storage
    from app.worker import ReplayWorker

    seen_urls = []

    def handler(request):
        seen_urls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    settings = Settings(
        target_webhook_url="https://allowed.example.com/webhook",
        database_path=str(tmp_path / "redir.sqlite3"),
        allowed_target_hosts=("allowed.example.com",),
    )
    storage = Storage(settings.database_path)
    event, _ = storage.insert_event("stripe", "k-redir-1", b'{"ok":true}', "application/json")
    claimed = storage.claim(event["id"], settings.delivery_lease_seconds)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            worker = ReplayWorker(storage, settings, client)
            return await worker.deliver(claimed, stage="replay")

    status = asyncio.run(_run())
    assert status == "pending_retry"
    assert seen_urls == ["https://allowed.example.com/webhook"]


def test_backoff_jitter_bounds_and_anti_thundering_herd(tmp_path):
    """Exponential backoff with jitter spreads retry timestamps within bounded +/- jitter_ratio."""
    from app.storage import Storage

    storage = Storage(str(tmp_path / "jitter.sqlite3"))
    delays = []
    for i in range(12):
        ev, _ = storage.insert_event("stripe", f"j-{i}", b'{"ok":true}', "application/json")
        claimed = storage.claim(ev["id"], 30.0)
        before = time.time()
        st = storage.complete(
            claimed["id"], claimed["attempts"], error="503",
            max_retries=5, base_seconds=10.0, cap_seconds=60.0, jitter_ratio=0.2,
        )
        assert st == "pending_retry"
        row = storage.get_event(ev["id"])
        delay = row["next_retry_at"] - before
        assert 7.8 <= delay <= 12.2
        delays.append(round(delay, 4))
    assert len(set(delays)) > 1, "Jitter must spread retries instead of scheduling all at identical timestamp"


def test_settings_rejects_invalid_retry_jitter_ratio():
    for bad_ratio in (-0.1, 1.5):
        cfg = Settings(target_webhook_url="https://target.example/hook", retry_jitter_ratio=bad_ratio)
        try:
            cfg.validate()
            assert False, f"Expected ValueError for retry_jitter_ratio={bad_ratio}"
        except ValueError as exc:
            assert "RETRY_JITTER_RATIO" in str(exc)


def test_stats_reconciliation_invariant_balanced(factory):
    """GET /stats runs in one WAL snapshot, emits X-Reconciliation-Unmatched-Delta header, and proves balance."""
    responses = [200, 503]
    app = factory(lambda req: httpx.Response(responses.pop(0)))
    with TestClient(app) as client:
        client.post("/webhooks/stripe", content=b'{"id":"1"}', headers={"Idempotency-Key": "rec-1"})
        client.post("/webhooks/stripe", content=b'{"id":"2"}', headers={"Idempotency-Key": "rec-2"})

        base_resp = client.get("/stats")
        assert base_resp.headers["x-reconciliation-unmatched-delta"] == "0"
        base = base_resp.json()
        assert set(base.keys()) == {"received", "delivered", "deduplicated", "pending_retry", "dead_letter"}

        rec_resp = client.get("/stats?include_reconciliation=true")
        rec = rec_resp.json()["reconciliation"]
        assert int(rec_resp.headers["x-reconciliation-unmatched-delta"]) == rec["unmatched_delta"]
        assert rec["received"] == 2
        assert rec["delivered"] == 1
        assert rec["pending_retry"] == 1
        assert rec["dead_letter"] == 0
        assert rec["accounted"] == 2
        assert rec["unmatched_delta"] == 0
        assert rec["balanced"] is True


def test_stats_single_wal_snapshot_ignores_concurrent_writer(tmp_path):
    """Explicit BEGIN in storage.stats() pins one WAL snapshot even when another connection commits mid-read."""
    import sqlite3
    from contextlib import contextmanager
    from app.storage import Storage

    storage = Storage(str(tmp_path / "wal_snap.sqlite3"))
    ev1, _ = storage.insert_event("stripe", "snap-1", b'{"id":1}', "application/json")
    storage.record_trace(
        event_id=ev1["id"], idempotency_key="snap-1", source="stripe",
        stage="intake", status="accepted", latency_ms=1.0,
    )

    real_connect = storage.connect
    writer_committed = False

    class InterleavedConn:
        def __init__(self, inner: sqlite3.Connection):
            self._inner = inner

        def execute(self, sql: str, *args, **kwargs):
            nonlocal writer_committed
            res = self._inner.execute(sql, *args, **kwargs)
            # Right after the first SELECT pins the WAL read snapshot, commit a brand-new event on a 2nd writer!
            if not writer_committed and "GROUP BY status" in sql and "source" not in sql:
                writer_committed = True
                w = sqlite3.connect(storage.path, timeout=30, isolation_level=None)
                try:
                    w.execute("PRAGMA journal_mode=WAL")
                    w.execute("BEGIN IMMEDIATE")
                    w.execute(
                        "INSERT INTO events (id, source, dedupe_key, payload, content_type, status, attempts, created_at, updated_at) "
                        "VALUES ('ev-concurrent', 'stripe', 'snap-2', X'7B7D', 'application/json', 'delivered', 1, 1.0, 1.0)"
                    )
                    w.execute(
                        "INSERT INTO traces (trace_id, event_id, idempotency_key, source, stage, status, validation_errors, latency_ms, attempt, created_at) "
                        "VALUES ('tr-concurrent', 'ev-concurrent', 'snap-2', 'stripe', 'intake', 'accepted', '[]', 1.0, 0, '2026-12-26T00:00:00Z')"
                    )
                    w.commit()
                finally:
                    w.close()
            return res

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    @contextmanager
    def wrapped_connect():
        with real_connect() as conn:
            yield InterleavedConn(conn)

    storage.connect = wrapped_connect  # type: ignore[method-assign]
    snap = storage.stats(include_validation=True, include_by_source=True, include_reconciliation=True)

    assert writer_committed is True
    # Every query inside stats() must reflect the pre-commit snapshot (1 event, 1 trace), NOT 2!
    assert snap["received"] == 1
    assert snap["by_source"]["stripe"]["received"] == 1
    assert snap["total_traces"] == 1
    assert snap["reconciliation"]["unmatched_delta"] == 0
    assert snap["reconciliation"]["balanced"] is True

    # A subsequent fresh read sees the newly committed concurrent event (2 events, 2 traces)
    storage.connect = real_connect  # type: ignore[method-assign]
    fresh = storage.stats(include_validation=True, include_by_source=True, include_reconciliation=True)
    assert fresh["received"] == 2
    assert fresh["by_source"]["stripe"]["received"] == 2
    assert fresh["total_traces"] == 2
    assert fresh["reconciliation"]["unmatched_delta"] == 0


def test_ignored_fields_emit_audit_log_with_key_and_without_values(factory, caplog):
    """Stripping IDEMPOTENCY_IGNORE_FIELDS logs field names + idempotency key and never leaks sentinel values anywhere."""
    import logging

    sentinel_1 = "SENTINEL_VAL_998123_A"
    sentinel_2 = "SENTINEL_VAL_998123_B"
    app = factory(lambda req: httpx.Response(200), idempotency_ignore_fields=("attempt", "sent_at"))
    with TestClient(app) as client:
        r1 = client.post(
            "/webhooks/crm",
            content=f'{{"lead_id":"L1","attempt":1,"sent_at":"{sentinel_1}"}}'.encode(),
            headers={"Idempotency-Key": "audit-key-7"},
        )
        assert r1.status_code == 202
        with caplog.at_level(logging.INFO, logger="app.main"):
            r2 = client.post(
                "/webhooks/crm",
                content=f'{{"lead_id":"L1","attempt":2,"sent_at":"{sentinel_2}"}}'.encode(),
                headers={"Idempotency-Key": "audit-key-7"},
            )
        assert r2.status_code == 200
    matched = [r for r in caplog.records if "idempotency_ignored_fields_stripped" in r.getMessage()]
    assert matched, "Expected audit log line for stripped volatile fields"
    msg = matched[0].getMessage()
    assert "idempotency_key=audit-key-7" in msg
    assert "fields=attempt,sent_at" in msg
    assert sentinel_1 not in caplog.text and sentinel_2 not in caplog.text
    for rec in caplog.records:
        raw_blob = f"{rec.getMessage()} {rec.args!r}"
        assert sentinel_1 not in raw_blob and sentinel_2 not in raw_blob


def test_ignored_fields_logging_failure_never_breaks_retry(factory, monkeypatch):
    """A broken logger must never turn a normal duplicate retry into HTTP 500."""
    import app.main as main_mod

    def boom(*args, **kwargs):
        raise OSError("disk full")

    app = factory(lambda req: httpx.Response(200), idempotency_ignore_fields=("attempt",))
    with TestClient(app) as client:
        r1 = client.post(
            "/webhooks/crm",
            content=b'{"lead_id":"L1","attempt":1}',
            headers={"Idempotency-Key": "audit-key-err"},
        )
        assert r1.status_code == 202
        monkeypatch.setattr(main_mod.logger, "info", boom)
        r2 = client.post(
            "/webhooks/crm",
            content=b'{"lead_id":"L1","attempt":2}',
            headers={"Idempotency-Key": "audit-key-err"},
        )
        assert r2.status_code == 200
        assert r2.json()["status"] == "duplicate_ignored"


def test_dns_pinning_blocks_every_explicit_cidr_and_ipv4_mapped_v6(tmp_path, monkeypatch):
    """Data-driven CI check: every EXPLICIT_DISALLOWED_NETWORKS CIDR + loopback/metadata/IPv4-mapped IPv6 is rejected."""
    import asyncio
    import socket
    from app.storage import Storage
    from app.worker import EXPLICIT_DISALLOWED_NETWORKS, ReplayWorker

    cidr_samples = [str(next(net.hosts())) for net in EXPLICIT_DISALLOWED_NETWORKS]
    extra_samples = ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::ffff:10.0.0.1"]
    all_bad_ips = cidr_samples + extra_samples
    assert len(cidr_samples) == len(EXPLICIT_DISALLOWED_NETWORKS)

    for idx, bad_ip in enumerate(all_bad_ips):
        upstream_calls = []
        family = socket.AF_INET6 if ":" in bad_ip else socket.AF_INET

        def fake_getaddrinfo(host, port, _ip=bad_ip, _fam=family, **kwargs):
            sockaddr = (_ip, port, 0, 0) if _fam == socket.AF_INET6 else (_ip, port)
            return [(_fam, socket.SOCK_STREAM, 6, "", sockaddr)]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        settings = Settings(
            target_webhook_url="https://rebind.example.com/hook",
            database_path=str(tmp_path / f"rebind_{idx}.sqlite3"),
            allowed_target_hosts=("rebind.example.com",),
            block_private_target_ips=True,
        )
        storage = Storage(settings.database_path)
        ev, _ = storage.insert_event("stripe", f"k-{idx}", b'{"ok":true}', "application/json")
        claimed = storage.claim(ev["id"], 30.0)

        async def _run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: upstream_calls.append(req) or httpx.Response(200))) as client:
                worker = ReplayWorker(storage, settings, client)
                return await worker.deliver(claimed, stage="replay")

        status = asyncio.run(_run())
        assert upstream_calls == [], f"Upstream must NOT be called for {bad_ip}"
        assert status == "pending_retry"
        traces, _ = storage.list_traces(event_id=ev["id"])
        assert "disallowed private/internal IP" in (traces[0]["error"] or "")


def test_dns_pinning_filters_every_getaddrinfo_address_not_just_first(tmp_path, monkeypatch):
    """If getaddrinfo returns a public IP first and an IPv4-mapped loopback second, fail closed with zero upstream calls."""
    import asyncio
    import socket
    from app.storage import Storage
    from app.worker import ReplayWorker

    upstream_calls = []

    def fake_getaddrinfo(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    settings = Settings(
        target_webhook_url="https://mixed.example.com/hook",
        database_path=str(tmp_path / "mixed.sqlite3"),
        allowed_target_hosts=("mixed.example.com",),
        block_private_target_ips=True,
    )
    storage = Storage(settings.database_path)
    ev, _ = storage.insert_event("stripe", "k-mixed", b'{"ok":true}', "application/json")
    claimed = storage.claim(ev["id"], 30.0)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: upstream_calls.append(req) or httpx.Response(200))) as client:
            worker = ReplayWorker(storage, settings, client)
            return await worker.deliver(claimed, stage="replay")

    status = asyncio.run(_run())
    assert upstream_calls == []
    assert status == "pending_retry"
    traces, _ = storage.list_traces(event_id=ev["id"])
    assert "disallowed private/internal IP" in (traces[0]["error"] or "")


def test_dns_pinning_connects_to_ip_preserving_host_and_sni(tmp_path, monkeypatch):
    """DNS pinning connects directly to the resolved public IP while preserving Host header and TLS SNI."""
    import asyncio
    import socket
    from app.storage import Storage
    from app.worker import ReplayWorker

    captured = []

    def fake_getaddrinfo(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def handler(request):
        captured.append(request)
        return httpx.Response(200)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    settings = Settings(
        target_webhook_url="https://hooks.example.com/ingest",
        database_path=str(tmp_path / "pin.sqlite3"),
        allowed_target_hosts=("hooks.example.com",),
        block_private_target_ips=True,
    )
    storage = Storage(settings.database_path)
    ev, _ = storage.insert_event("stripe", "k-pin", b'{"ok":true}', "application/json")
    claimed = storage.claim(ev["id"], 30.0)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            worker = ReplayWorker(storage, settings, client)
            return await worker.deliver(claimed, stage="replay")

    status = asyncio.run(_run())
    assert status == "delivered"
    assert len(captured) == 1
    assert str(captured[0].url) == "https://93.184.216.34/ingest"
    assert captured[0].headers["host"] == "hooks.example.com"
    assert captured[0].extensions.get("sni_hostname") == "hooks.example.com"


def test_replay_preserves_original_webhook_received_at_header(tmp_path):
    """Out-of-order replay safety: X-Webhook-Received-At preserves original intake timestamp across retries/replays."""
    import asyncio
    from app.storage import Storage
    from app.worker import ReplayWorker

    seen_headers = []

    def handler(request):
        seen_headers.append(dict(request.headers))
        return httpx.Response(503 if len(seen_headers) == 1 else 200)

    settings = Settings(
        target_webhook_url="https://hooks.example.com/crm",
        database_path=str(tmp_path / "recv_at.sqlite3"),
        allowed_target_hosts=("hooks.example.com",),
    )
    storage = Storage(settings.database_path)
    ev, _ = storage.insert_event("crm", "k-order-1", b'{"lead":"L1","status":"new"}', "application/json")
    first_claim = storage.claim(ev["id"], 30.0)

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            worker = ReplayWorker(storage, settings, client)
            s1 = await worker.deliver(first_claim, stage="delivery")
            assert s1 == "pending_retry"
            await asyncio.sleep(0.05)
            s2 = await worker.replay_event(ev["id"], reset_dead=True)
            assert s2 == "delivered"

    asyncio.run(_run())
    assert len(seen_headers) == 2
    assert seen_headers[0]["x-webhook-received-at"] == seen_headers[1]["x-webhook-received-at"]
    assert seen_headers[0]["x-webhook-received-at"].endswith("Z")
    assert seen_headers[0]["x-webhook-replayed"] == "false"
    assert seen_headers[1]["x-webhook-replayed"] == "true"


def test_reconcile_ids_diffs_exact_id_sets_and_respects_edge_slack(factory):
    """GET /reconcile/ids returns exact intake/delivered/unprocessed ID sets and excludes in-flight events inside edge slack."""
    responses = [200, 503, 503]
    app = factory(lambda req: httpx.Response(responses.pop(0)))
    with TestClient(app) as client:
        t0 = time.time() - 5.0
        r1 = client.post("/webhooks/orders", content=b'{"id":"1"}', headers={"Idempotency-Key": "ord-ok"})
        r2 = client.post("/webhooks/orders", content=b'{"id":"2"}', headers={"Idempotency-Key": "ord-miss"})
        assert r1.status_code == 202 and r2.status_code == 202

        # With edge_slack_seconds=0, both events are inside the window and exact ID sets diff cleanly
        now = time.time() + 1.0
        full = client.get(f"/reconcile/ids?since={t0}&until={now}&edge_slack_seconds=0&source=orders").json()
        assert full["intake_ids"] == ["ord-ok", "ord-miss"]
        assert full["delivered_ids"] == ["ord-ok"]
        assert full["unprocessed_ids"] == ["ord-miss"]
        assert full["counts"] == {"intake": 2, "delivered": 1, "unprocessed": 1}

        # With default 2-hour edge slack (7200s), brand-new events at the edge aren't falsely flagged as missing
        r3 = client.post("/webhooks/orders", content=b'{"id":"3"}', headers={"Idempotency-Key": "ord-late"})
        assert r3.status_code == 202
        slacked = client.get(f"/reconcile/ids?since={t0}&until={time.time() + 1.0}&edge_slack_seconds=7200").json()
        assert slacked["unprocessed_ids"] == []
        assert slacked["counts"]["intake"] == 0


def test_reconcile_ids_caps_window_and_paginates_with_keyset_cursor(factory):
    """GET /reconcile/ids rejects windows > 7 days (422) and paginates bounded slices via (created_at, rowid) cursor."""
    responses = [200, 503, 200]
    app = factory(lambda req: httpx.Response(responses.pop(0)))
    with TestClient(app) as client:
        t0 = time.time() - 5.0
        for key in ("pg-1", "pg-2", "pg-3"):
            r = client.post("/webhooks/orders", content=f'{{"k":"{key}"}}'.encode(), headers={"Idempotency-Key": key})
            assert r.status_code == 202

        now = time.time() + 1.0
        # Window > 7 days rejected with 422
        too_wide = client.get(f"/reconcile/ids?since={now - 8 * 86400}&until={now}&edge_slack_seconds=0")
        assert too_wide.status_code == 422
        assert "7 days" in too_wide.json()["detail"]

        # Malformed cursor rejected with 422
        bad_cur = client.get(f"/reconcile/ids?since={t0}&until={now}&edge_slack_seconds=0&cursor=garbage")
        assert bad_cur.status_code == 422

        # Cursor without explicit pinned since/until rejected with 422 so until=now cannot drift mid-walk
        unpinned_cur = client.get("/reconcile/ids?edge_slack_seconds=0&cursor=1.0:1")
        assert unpinned_cur.status_code == 422
        assert "pinned" in unpinned_cur.json()["detail"]

        # Keyset pagination with limit=2 walks all 3 IDs with zero gaps or duplicates
        p1 = client.get(f"/reconcile/ids?since={t0}&until={now}&edge_slack_seconds=0&limit=2").json()
        assert p1["intake_ids"] == ["pg-1", "pg-2"]
        assert p1["unprocessed_ids"] == ["pg-2"]
        assert p1["truncated"] is True
        assert p1["next_cursor"]

        # Shifting until by even +1s with the same cursor fails closed with 422 (window hash mismatch)
        drifted = client.get(
            f"/reconcile/ids?since={t0}&until={now + 1.0}&edge_slack_seconds=0&limit=2&cursor={p1['next_cursor']}"
        )
        assert drifted.status_code == 422
        assert "window hash mismatch" in drifted.json()["detail"].lower()

        p2 = client.get(
            f"/reconcile/ids?since={t0}&until={now}&edge_slack_seconds=0&limit=2&cursor={p1['next_cursor']}"
        ).json()
        assert p2["intake_ids"] == ["pg-3"]
        assert p2["delivered_ids"] == ["pg-3"]
        assert p2["unprocessed_ids"] == []
        assert p2["truncated"] is False
        assert p2["next_cursor"] is None


# --- 409 idempotency_conflict existing_status & deduplicated alert tests ---

def test_idempotency_conflict_reports_existing_status_across_event_states(factory):
    """409 idempotency_conflict exposes stored event's current existing_status while preserving all legacy fields."""
    # Delivery outcomes: ev-del -> 200 (delivered), ev-retry -> 503 (pending_retry), ev-dlq -> 500 (dead_letter with max_retries=0)
    responses = [200, 503, 500]
    app = factory(lambda req: httpx.Response(responses.pop(0)), max_retries=0)
    with TestClient(app) as client:
        # 1) delivered event
        r_del = client.post("/webhooks/orders", content=b'{"id":1,"amt":10}', headers={"Idempotency-Key": "k-del"})
        assert r_del.status_code == 202
        c_del = client.post("/webhooks/orders", content=b'{"id":1,"amt":99}', headers={"Idempotency-Key": "k-del"})
        assert c_del.status_code == 409
        body_del = c_del.json()
        assert body_del["detail"] == "Idempotency key reused with a different payload"
        assert body_del["status"] == "idempotency_conflict"
        assert body_del["event_id"] == r_del.json()["event_id"]
        assert body_del["idempotency_key"] == "k-del"
        assert body_del["existing_status"] == "delivered"
        assert len(body_del["stored_hash_prefix"]) == 12
        assert len(body_del["incoming_hash_prefix"]) == 12
        assert body_del["stored_hash_prefix"] != body_del["incoming_hash_prefix"]
        assert body_del["conflict_count"] == 1
        assert body_del["alert_deduplicated"] is False

        # 2) dead_letter event (max_retries=0 turns first failure directly into dead_letter)
        r_dlq = client.post("/webhooks/orders", content=b'{"id":2,"amt":10}', headers={"Idempotency-Key": "k-dlq"})
        assert r_dlq.status_code == 202
        c_dlq = client.post("/webhooks/orders", content=b'{"id":2,"amt":20}', headers={"Idempotency-Key": "k-dlq"})
        assert c_dlq.status_code == 409
        assert c_dlq.json()["existing_status"] == "dead_letter"

        # 3) pending_retry event (simulate event in pending_retry status)
        ev_pending, inserted = app.state.storage.insert_event(
            "orders", "k-pending", b'{"id":3,"amt":10}', "application/json"
        )
        assert inserted is True
        c_pending = client.post("/webhooks/orders", content=b'{"id":3,"amt":30}', headers={"Idempotency-Key": "k-pending"})
        assert c_pending.status_code == 409
        assert c_pending.json()["existing_status"] == "pending_delivery"

        # Transition to pending_retry and re-check existing_status dynamically reflects current state
        claimed = app.state.storage.claim(ev_pending["id"], 30.0)
        assert claimed is not None
        app.state.storage.complete(
            claimed["id"], claimed["attempts"], error="503",
            max_retries=3, base_seconds=60.0, cap_seconds=300.0,
        )
        c_retry = client.post("/webhooks/orders", content=b'{"id":3,"amt":31}', headers={"Idempotency-Key": "k-pending"})
        assert c_retry.status_code == 409
        assert c_retry.json()["existing_status"] == "pending_retry"
        assert c_retry.json()["conflict_count"] == 2
        assert c_retry.json()["alert_deduplicated"] is True


def test_idempotency_conflict_deduplicates_alerts_under_noisy_retries(factory, caplog):
    """50 conflicting retries for the same (source, key) increment conflict_count 1..50 but fire only ONE alert and ONE warning log."""
    import logging

    alert_payloads = []
    secret_payload_canary = "CANARY_MUTATED_PAYLOAD_DO_NOT_LEAK_7741"

    def handler(request):
        if str(request.url).endswith("/alert"):
            alert_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200)
        return httpx.Response(200)

    app = factory(handler, alert_webhook_url="https://alerts.example/alert")
    with TestClient(app) as client:
        first = client.post(
            "/webhooks/billing",
            content=b'{"order_id":"ord-1","amount":100}',
            headers={"Idempotency-Key": "noisy-key-1"},
        )
        assert first.status_code == 202

        with caplog.at_level(logging.WARNING, logger="app.main"):
            for attempt in range(1, 51):
                resp = client.post(
                    "/webhooks/billing",
                    content=json.dumps({
                        "order_id": "ord-1",
                        "amount": 100 + attempt,
                        "note": secret_payload_canary,
                    }).encode("utf-8"),
                    headers={"Idempotency-Key": "noisy-key-1"},
                )
                assert resp.status_code == 409
                body = resp.json()
                assert body["existing_status"] == "delivered"
                assert body["conflict_count"] == attempt
                assert body["alert_deduplicated"] is (attempt > 1)

        # Strictly ONE webhook alert and ONE warning log despite 50 conflicting retries
        assert len(alert_payloads) == 1
        alert_text = alert_payloads[0]["text"]
        assert "source=billing" in alert_text
        assert "key=noisy-key-1" in alert_text
        assert "existing_status=delivered" in alert_text
        assert secret_payload_canary not in alert_text

        warn_records = [
            r for r in caplog.records
            if "idempotency_conflict_detected" in r.getMessage()
        ]
        assert len(warn_records) == 1
        assert secret_payload_canary not in caplog.text

        # Persisted conflict row in SQLite matches count=50
        stored_conflict = app.state.storage.get_idempotency_conflict("billing", "noisy-key-1")
        assert stored_conflict is not None
        assert stored_conflict["conflict_count"] == 50
        assert stored_conflict["alert_deduplicated"] is True

        # Per-source scoping: same key on a DIFFERENT source fires its own single alert
        other_first = client.post(
            "/webhooks/crm",
            content=b'{"order_id":"ord-1","amount":100}',
            headers={"Idempotency-Key": "noisy-key-1"},
        )
        assert other_first.status_code == 202
        other_conflict = client.post(
            "/webhooks/crm",
            content=b'{"order_id":"ord-1","amount":999}',
            headers={"Idempotency-Key": "noisy-key-1"},
        )
        assert other_conflict.status_code == 409
        assert other_conflict.json()["conflict_count"] == 1
        assert other_conflict.json()["alert_deduplicated"] is False
        assert len(alert_payloads) == 2


def test_idempotency_conflict_alert_failure_never_breaks_409(factory):
    """If the alert webhook returns 500 or times out, intake still returns a clean 409 response."""
    def handler(request):
        if str(request.url).endswith("/alert"):
            raise httpx.ConnectError("alert sink down", request=request)
        return httpx.Response(200)

    app = factory(handler, alert_webhook_url="https://alerts.example/alert")
    with TestClient(app) as client:
        assert client.post(
            "/webhooks/stripe",
            content=b'{"id":"evt_1","v":1}',
            headers={"Idempotency-Key": "err-alert-key"},
        ).status_code == 202
        r = client.post(
            "/webhooks/stripe",
            content=b'{"id":"evt_1","v":2}',
            headers={"Idempotency-Key": "err-alert-key"},
        )
        assert r.status_code == 409
        body = r.json()
        assert body["status"] == "idempotency_conflict"
        assert body["existing_status"] == "delivered"
        assert body["conflict_count"] == 1
        assert body["alert_deduplicated"] is False
