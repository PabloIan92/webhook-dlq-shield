"""Strict webhook payload validation, idempotency helpers, and secret sanitization."""

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Mapping

from app.config import Settings

SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "x-webhook-secret",
    "x-webhook-signature",
    "x-admin-api-key",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
    "x-csrf-token",
    "x-hub-signature",
    "x-hub-signature-256",
    "stripe-signature",
})

SAFE_KEY_HEADER_NAMES = frozenset({
    "idempotency-key",
    "x-idempotency-key",
})

SENSITIVE_HEADER_SUBSTRINGS = (
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "signature",
    "auth",
    "api-key",
    "apikey",
)

_SECRET_TEXT_PATTERNS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+"), "Bearer [REDACTED]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}"), "[REDACTED_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bbot\d{6,}:[A-Za-z0-9_\-]{20,}"), "bot[REDACTED]"),
    (re.compile(r"(https?://)([^:/@\s]+):([^/@\s]+)@"), r"\1[REDACTED]:[REDACTED]@"),
)


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    errors: list[dict[str, str]]
    http_status: int = 200
    parsed_payload: dict[str, Any] | None = None

    @property
    def summary(self) -> str | None:
        if self.valid:
            return None
        return "; ".join(f"{e['field']}: {e['message']}" for e in self.errors)[:1000]


def sanitize_text(text: str | None) -> str | None:
    """Redact common token/credential patterns from error or log strings."""
    if text is None:
        return None
    cleaned = text
    for pattern, replacement in _SECRET_TEXT_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def is_sensitive_header(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in SAFE_KEY_HEADER_NAMES:
        return False
    if lowered in SENSITIVE_HEADER_NAMES:
        return True
    return any(sub in lowered for sub in SENSITIVE_HEADER_SUBSTRINGS)


def sanitize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a JSON-safe header map with sensitive headers and token values redacted."""
    sanitized: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = raw_name.strip().lower()
        if is_sensitive_header(name):
            sanitized[name] = "[REDACTED]"
        else:
            sanitized[name] = (sanitize_text(str(raw_value)) or "")[:500]
    return sanitized


def compute_idempotency_key(source: str, payload: bytes) -> str:
    """Compute a deterministic SHA-256 idempotency key bound to source + payload."""
    hasher = hashlib.sha256()
    hasher.update(source.encode("utf-8"))
    hasher.update(b":")
    hasher.update(payload)
    return hasher.hexdigest()


def compute_canonical_payload_hash(payload: bytes) -> str:
    """Compute a canonical hash for payload idempotency comparison.

    Parses valid UTF-8 JSON and re-serializes with sort_keys=True,
    separators=(',', ':'), ensure_ascii=False. If the payload is not
    valid UTF-8 JSON, falls back to hashing the raw bytes.
    """
    try:
        decoded = payload.decode("utf-8")
        parsed = json.loads(decoded)
        canonical = json.dumps(parsed, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except (UnicodeDecodeError, json.JSONDecodeError):
        return hashlib.sha256(payload).hexdigest()


def resolve_idempotency_headers(headers: Mapping[str, str]) -> tuple[str | None, str | None]:
    """Extract Idempotency-Key / X-Idempotency-Key; returns (key, error_message)."""
    std_key = headers.get("idempotency-key")
    x_key = headers.get("x-idempotency-key")
    if std_key is not None and x_key is not None and std_key != x_key:
        return None, "Conflicting Idempotency-Key and X-Idempotency-Key headers"
    key = std_key if std_key is not None else x_key
    if key is not None and not (1 <= len(key) <= 255):
        return None, "Invalid idempotency key"
    return key, None


def _get_header_ci(headers: Mapping[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for name, value in headers.items():
        if name.lower() == target_lower:
            return value
    return None


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "null":
        return value is None
    return True


def _validate_schema(data: Any, schema: dict[str, Any], path: str,
                     strict_additional: bool) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    expected_type = schema.get("type")
    if expected_type and not _matches_json_type(data, expected_type):
        errors.append({
            "field": path,
            "code": "type_mismatch",
            "message": f"Expected type '{expected_type}'",
        })
        return errors

    if "enum" in schema and data not in schema["enum"]:
        errors.append({
            "field": path,
            "code": "enum_mismatch",
            "message": f"Value must be one of {schema['enum']}",
        })

    if isinstance(data, str):
        min_len = schema.get("minLength")
        max_len = schema.get("maxLength")
        if min_len is not None and len(data) < min_len:
            errors.append({
                "field": path,
                "code": "min_length",
                "message": f"String length must be >= {min_len}",
            })
        if max_len is not None and len(data) > max_len:
            errors.append({
                "field": path,
                "code": "max_length",
                "message": f"String length must be <= {max_len}",
            })

    if isinstance(data, (int, float)) and not isinstance(data, bool):
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and data < minimum:
            errors.append({
                "field": path,
                "code": "minimum",
                "message": f"Value must be >= {minimum}",
            })
        if maximum is not None and data > maximum:
            errors.append({
                "field": path,
                "code": "maximum",
                "message": f"Value must be <= {maximum}",
            })

    if isinstance(data, list) and "items" in schema and isinstance(schema["items"], dict):
        for idx, item in enumerate(data):
            errors.extend(_validate_schema(item, schema["items"], f"{path}[{idx}]", strict_additional))

    if isinstance(data, dict):
        for req in schema.get("required", ()):
            if req not in data or data[req] is None or (isinstance(data[req], str) and not data[req].strip()):
                errors.append({
                    "field": f"{path}.{req}" if path != "$" else req,
                    "code": "missing_required_field",
                    "message": f"Missing or empty required field '{req}'",
                })
        properties = schema.get("properties", {})
        for key, prop_schema in properties.items():
            if key in data and isinstance(prop_schema, dict):
                child_path = f"{path}.{key}" if path != "$" else key
                errors.extend(_validate_schema(data[key], prop_schema, child_path, strict_additional))
        additional = schema.get("additionalProperties")
        forbid_extra = additional is False or (additional is None and strict_additional)
        if forbid_extra:
            for key in data:
                if key not in properties:
                    child_path = f"{path}.{key}" if path != "$" else key
                    errors.append({
                        "field": child_path,
                        "code": "unexpected_field",
                        "message": f"Unexpected field '{key}' (additionalProperties=false)",
                    })
    return errors


def validate_webhook_payload(payload: bytes, headers: Mapping[str, str],
                             source: str, settings: Settings) -> ValidationResult:
    """Validate headers, Content-Type, JSON structure, required fields, and strict schema."""
    errors: list[dict[str, str]] = []

    for header_name in settings.required_headers:
        val = _get_header_ci(headers, header_name)
        if val is None or not val.strip():
            errors.append({
                "field": f"header:{header_name}",
                "code": "missing_header",
                "message": f"Missing required header '{header_name}'",
            })
    if errors:
        return ValidationResult(valid=False, errors=errors, http_status=422)

    content_type = (_get_header_ci(headers, "content-type") or "").strip()
    media_type = content_type.split(";")[0].strip().lower()
    is_json_ct = media_type == "application/json" or media_type.endswith("+json")
    schema = settings.schema_for_source(source)
    has_schema_rules = bool(
        settings.strict_validation
        or settings.require_json_content_type
        or settings.required_fields
        or settings.allowed_fields
        or schema is not None
    )

    if (settings.strict_validation or settings.require_json_content_type) and not is_json_ct:
        return ValidationResult(
            valid=False,
            errors=[{
                "field": "header:Content-Type",
                "code": "invalid_content_type",
                "message": f"Expected application/json Content-Type, got '{media_type or 'none'}'",
            }],
            http_status=415,
        )

    if not (has_schema_rules or is_json_ct):
        return ValidationResult(valid=True, errors=[], http_status=200)

    if not payload.strip():
        return ValidationResult(
            valid=False,
            errors=[{
                "field": "body",
                "code": "empty_payload",
                "message": "Webhook payload must not be empty",
            }],
            http_status=422,
        )

    try:
        decoded = payload.decode("utf-8")
        parsed = json.loads(decoded)
    except UnicodeDecodeError:
        return ValidationResult(
            valid=False,
            errors=[{
                "field": "body",
                "code": "invalid_utf8",
                "message": "Webhook payload must be valid UTF-8 JSON",
            }],
            http_status=422,
        )
    except json.JSONDecodeError as exc:
        return ValidationResult(
            valid=False,
            errors=[{
                "field": "body",
                "code": "invalid_json",
                "message": f"Malformed JSON payload: {exc.msg} (line {exc.lineno}, col {exc.colno})",
            }],
            http_status=422,
        )

    if not settings.allow_non_object_json and not isinstance(parsed, dict):
        return ValidationResult(
            valid=False,
            errors=[{
                "field": "body",
                "code": "invalid_json_type",
                "message": f"Expected JSON object, got {type(parsed).__name__}",
            }],
            http_status=422,
        )

    if isinstance(parsed, dict):
        for field in settings.required_fields:
            if field not in parsed or parsed[field] is None or (
                isinstance(parsed[field], str) and not parsed[field].strip()
            ):
                errors.append({
                    "field": field,
                    "code": "missing_required_field",
                    "message": f"Missing or empty required field '{field}'",
                })
        if settings.allowed_fields:
            allowed_set = set(settings.allowed_fields)
            for key in parsed:
                if key not in allowed_set:
                    errors.append({
                        "field": key,
                        "code": "unexpected_field",
                        "message": f"Unexpected field '{key}' (additionalProperties=false)",
                    })

    if schema is not None:
        errors.extend(_validate_schema(
            parsed, schema, "$",
            strict_additional=settings.strict_additional_properties,
        ))

    if errors:
        return ValidationResult(valid=False, errors=errors, http_status=422)

    return ValidationResult(
        valid=True,
        errors=[],
        http_status=200,
        parsed_payload=parsed if isinstance(parsed, dict) else None,
    )
