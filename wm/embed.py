"""Watermark creation, embedding, extraction, and integrity helpers.

Traceability model
------------------
Every export event mints a unique watermark carrying the caller's export
id, the exporter identity (``subject``), the exact export timestamp and a
fresh random ``nonce``.  The artifact then binds that watermark to the
*exact visible rows* through a keyed HMAC envelope, and seals both rows and
token in the top-level ``integrity`` digest.

Consequences enforced by the test contract:

* repeated exports by the same exporter at the same instant still differ
  (random nonce);
* swapping in a bare token (e.g. the output of :func:`encode` for another
  export), an envelope minted for other rows, or an identity missing
  exporter/time fields makes :func:`extract` return ``{}``;
* deleting or replacing the ``watermark`` field breaks
  :func:`check_integrity` (and therefore :func:`extract`);
* visible rows are deep-copied and never reformatted.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping

WM_PREFIX = "WM1."
BINDING_FIELDS = ("export_id", "subject", "issued_at", "nonce")

# Internal service key for the HMAC bindings.  It is never embedded in an
# artifact, so a holder of an export cannot recompute a signature after
# editing payload, rows, or transplanting a watermark.
_SERVICE_SECRET = b"sec3-export-watermark/v1::artifact-binding-secret"


def _stamp(now: Any) -> str:
    """Return a full-resolution ISO-8601 timestamp for a datetime/string."""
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


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(payload: str) -> bytes:
    padding = "=" * (-len(payload) % 4)
    return base64.urlsafe_b64decode((payload + padding).encode("ascii"))


def _digest(data: Any) -> str:
    """Unkeyed canonical digest of the exact visible rows."""
    return hashlib.sha256(_canonical(data).encode("utf-8")).hexdigest()


def _sign(message: Any) -> str:
    """Keyed, deterministic signature over a canonical JSON message."""
    return hmac.new(
        _SERVICE_SECRET,
        _canonical(message).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _integrity_digest(rows: Any, token: str) -> str:
    """Seal covering both the visible rows and the watermark token."""
    return _sign({"rows": rows, "watermark": token})


def _decode(token: str) -> dict[str, Any]:
    if not isinstance(token, str) or not token.startswith(WM_PREFIX):
        raise ValueError("unrecognized watermark token")
    raw = _b64decode(token[len(WM_PREFIX) :])
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("watermark payload is not an object")
    return value


def new_watermark(export_id: str, subject: str, now: Any) -> dict:
    """Build the unique, exporter/time-bound content of one export."""
    return {
        "version": 1,
        "export_id": export_id,
        "subject": subject,
        "issued_at": _stamp(now),
        # Fresh CSPRNG nonce on every call: even identical arguments yield
        # distinct watermarks, so each export event is its own record.
        "nonce": secrets.token_hex(16),
    }


def encode(wm: Mapping[str, Any]) -> str:
    """Bare, unsigned transport encoding of watermark content.

    Artifacts produced by :func:`embed` use a signed data-bound envelope
    instead; a bare token therefore cannot be transplanted onto an export.
    """
    if not isinstance(wm, Mapping):
        raise TypeError("watermark must be a mapping")
    body = _canonical(dict(wm)).encode("utf-8")
    return WM_PREFIX + _b64encode(body)


def _bind_envelope(wm: Mapping[str, Any], rows_digest: str) -> str:
    """Signed envelope binding the watermark claims to one row digest."""
    signed = {"wm": dict(wm), "digest": rows_digest}
    envelope = dict(signed)
    envelope["sig"] = _sign(signed)
    return WM_PREFIX + _b64encode(_canonical(envelope).encode("utf-8"))


def validate_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return the list of protections a watermark policy fails to provide."""
    if not isinstance(policy, Mapping):
        return ["watermark policy must be a mapping"]

    issues: list[str] = []
    if not policy.get("unique_id"):
        issues.append("watermark policy requires a unique export identifier")
    if not policy.get("binding"):
        issues.append("watermark policy requires exporter and time binding")
    if not policy.get("random"):
        issues.append("watermark policy requires a random nonce component")
    if not policy.get("tamper_evident"):
        issues.append("watermark policy requires tamper-evident sealing")
    return issues


def embed(rows: list[dict], wm: Mapping[str, Any], policy: Mapping[str, Any]) -> dict:
    """Attach one watermark to a deep copy of a report, changing no values."""
    problems = validate_policy(policy)
    if problems:
        raise ValueError("; ".join(problems))
    if not isinstance(wm, Mapping):
        raise TypeError("watermark must be a mapping")

    # Deep copy so callers' objects are never aliased; do *not* reformat
    # values (e.g. float amounts must stay exactly as supplied).
    data = copy.deepcopy(list(rows))

    token = _bind_envelope(wm, _digest(data))
    return {
        "rows": data,
        "watermark": token,
        "integrity": _integrity_digest(data, token),
    }


def _has_full_binding(wm: Mapping[str, Any]) -> bool:
    """A traceable watermark must carry every identity/binding field."""
    for field in BINDING_FIELDS:
        value = wm.get(field)
        if value is None:
            return False
        if isinstance(value, str) and not value:
            return False
    return True


def extract(artifact: Mapping[str, Any]) -> dict:
    """Recover and validate the watermark embedded in an export artifact.

    Returns the watermark claims, or ``{}`` when the artifact is not a
    sealed export, the integrity seal fails, the token is a bare/foreign
    token, its signature is invalid, it was bound to different rows, or it
    is missing any exporter/time binding field.  Never raises on bad input.
    """
    if not isinstance(artifact, Mapping):
        return {}

    # Removing/replacing the watermark (or editing rows) breaks the seal,
    # in which case no trustworthy watermark can be recovered.
    if not check_integrity(artifact):
        return {}

    token = artifact.get("watermark")
    if not isinstance(token, str) or not token.startswith(WM_PREFIX):
        return {}

    try:
        envelope = _decode(token)
    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return {}

    wm = envelope.get("wm")
    rows_digest = envelope.get("digest")
    signature = envelope.get("sig")
    if not isinstance(wm, dict):
        # Bare output of encode() decodes to the claims directly and has no
        # signed envelope -- reject it as foreign/unbound.
        return {}
    if not isinstance(rows_digest, str) or not isinstance(signature, str):
        return {}

    expected_sig = _sign({"wm": wm, "digest": rows_digest})
    if not hmac.compare_digest(signature, expected_sig):
        return {}

    # The envelope must be bound to the exact rows carrying it.
    if not hmac.compare_digest(rows_digest, _digest(artifact.get("rows"))):
        return {}

    if not _has_full_binding(wm):
        return {}

    return wm


def verify(artifact: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    """Check an artifact against the full expected watermark identity."""
    if not isinstance(artifact, Mapping) or not isinstance(expected, Mapping):
        return False
    if not expected:
        return False

    found = extract(artifact)
    if not isinstance(found, Mapping) or not found:
        return False

    # Every binding field must match exactly (no length/prefix shortcuts).
    for field in BINDING_FIELDS:
        if found.get(field) != expected.get(field):
            return False

    # And any additional claimed field (e.g. version/owner) must also match.
    for key, value in expected.items():
        if found.get(key) != value:
            return False

    return True


def check_integrity(artifact: Mapping[str, Any]) -> bool:
    """Whether rows and watermark still match the keyed integrity seal.

    The seal covers both the visible rows and the exact watermark token, so
    deleting the watermark, swapping the token, or editing any row makes
    the recomputed seal differ.  Always returns a real ``bool`` and never
    raises on malformed input.
    """
    if not isinstance(artifact, Mapping):
        return False

    token = artifact.get("watermark")
    sealed = artifact.get("integrity")
    if not isinstance(token, str) or not isinstance(sealed, str):
        return False

    expected = _integrity_digest(artifact.get("rows"), token)
    return hmac.compare_digest(sealed, expected)


def export_batch(requests: list[dict], policy: Mapping[str, Any]) -> dict:
    """Export several independent report requests in a single call.

    Each request receives its own freshly minted, random-nonce watermark and
    its own sealed artifact; nothing is shared between requests.
    """
    exports: list[dict] = []
    for request in requests:
        wm = new_watermark(
            request["export_id"],
            request["subject"],
            request.get("now"),
        )
        exports.append(embed(request["rows"], wm, policy))
    return {"exports": exports}
