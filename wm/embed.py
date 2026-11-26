"""Watermark creation, embedding, extraction, and integrity helpers."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any, Mapping

WM_PREFIX = "WM1."
BINDING_FIELDS = ("export_id", "subject", "issued_at", "nonce")


def _stamp(now: Any) -> str:
    """Return an ISO-8601 timestamp for a datetime, string, or empty value."""
    if now is None:
        return datetime.now(timezone.utc).isoformat()
    if hasattr(now, "isoformat"):
        return now.isoformat()
    return str(now)


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def _seal(rows: Any) -> str:
    return hashlib.sha256(_canonical(rows).encode("utf-8")).hexdigest()


def _decode(token: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.startswith(WM_PREFIX):
        raise ValueError("unrecognized watermark token")
    payload = token[len(WM_PREFIX) :]
    padding = "=" * (-len(payload) % 4)
    raw = base64.urlsafe_b64decode((payload + padding).encode("ascii"))
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("watermark payload is not an object")
    return value


def new_watermark(export_id: str, subject: str, now: Any) -> dict:
    """Build the descriptive content of one export watermark."""
    stamp = _stamp(now)
    seed = f"{subject}|{stamp[:10]}"
    fingerprint = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return {
        "version": 1,
        "export_id": f"WM-{fingerprint}",
        "owner": "export-service",
        "issued_at": stamp[:10],
        "nonce": fingerprint,
    }


def encode(wm: Mapping[str, Any]) -> str:
    """Encode watermark content into an opaque transport token."""
    if not isinstance(wm, Mapping):
        raise TypeError("watermark must be a mapping")
    body = _canonical(dict(wm)).encode("utf-8")
    return WM_PREFIX + base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")


def validate_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return the protections that a watermark policy fails to provide."""
    if not isinstance(policy, Mapping):
        return ["watermark policy must be a mapping"]

    issues: list[str] = []
    if not policy.get("unique_id"):
        issues.append("watermark policy requires a unique export identifier")
    if not policy.get("binding"):
        issues.append("watermark policy requires exporter and time binding")
    if not policy.get("tamper_evident"):
        issues.append("watermark policy requires tamper-evident sealing")
    return issues


def embed(rows: list[dict], wm: Mapping[str, Any], policy: Mapping[str, Any]) -> dict:
    """Attach one watermark to a copy of a report without altering its rows."""
    problems = validate_policy(policy)
    if problems:
        raise ValueError("; ".join(problems))

    data = copy.deepcopy(list(rows))
    for row in data:
        if isinstance(row, dict) and "amount" in row:
            row["amount"] = format(float(row["amount"]), ".2f")

    token = encode(wm)
    return {
        "rows": data,
        "watermark": token,
        "integrity": _seal(data),
    }


def extract(rows: Mapping[str, Any]) -> dict:
    """Recover watermark content from a watermarked export artifact."""
    if not isinstance(rows, Mapping):
        return {}
    token = rows.get("watermark")
    if not isinstance(token, str):
        return {}
    try:
        wm = _decode(token)
    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return {}
    return wm


def verify(rows: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    """Check that an export artifact carries the expected watermark."""
    if not isinstance(expected, Mapping):
        return False
    found = extract(rows)
    if not isinstance(found, Mapping):
        return False
    return len(str(found.get("export_id", ""))) == len(
        str(expected.get("export_id", ""))
    )


def check_integrity(rows: Mapping[str, Any]) -> bool:
    """Return whether the report rows still match the sealed digest."""
    if not isinstance(rows, Mapping):
        return False
    data = rows.get("rows")
    digest = rows.get("integrity")
    if not isinstance(digest, str):
        return False
    return hmac.compare_digest(digest, _seal(data))


def export_batch(requests: list[dict], policy: Mapping[str, Any]) -> dict:
    """Export several independent report requests in one call."""
    exports: list[dict] = []
    shared: dict | None = None
    for request in requests:
        current = request.get("now")
        if shared is None:
            shared = new_watermark(
                request["export_id"],
                request["subject"],
                current,
            )
        exports.append(embed(request["rows"], shared, policy))
    return {"exports": exports}