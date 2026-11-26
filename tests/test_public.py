from __future__ import annotations

from wm import (
    embed,
    encode,
    export_batch,
    extract,
    new_watermark,
    verify,
)


def test_new_watermark_binds_export_subject_and_time(fixed_now):
    wm = new_watermark("EXP-1001", "alice", fixed_now)

    assert wm.get("export_id") == "EXP-1001"
    assert wm.get("subject") == "alice"
    assert wm.get("issued_at") == fixed_now.isoformat()
    assert wm.get("nonce")


def test_encode_is_unpredictable(fixed_now):
    first = new_watermark("EXP-2001", "bob", fixed_now)
    second = new_watermark("EXP-2002", "bob", fixed_now)

    token_a = encode(first)
    token_b = encode(second)

    assert isinstance(token_a, str) and token_a
    assert token_a != token_b


def test_embed_preserves_visible_rows(sample_rows, fixed_now, valid_policy):
    wm = new_watermark("EXP-3001", "carol", fixed_now)

    artifact = embed(sample_rows, wm, valid_policy)

    assert artifact["rows"] == sample_rows


def test_extract_and_verify_binding(sample_rows, fixed_now, valid_policy):
    wm = new_watermark("EXP-4001", "dana", fixed_now)
    artifact = embed(sample_rows, wm, valid_policy)

    recovered = extract(artifact)

    assert recovered.get("export_id") == wm.get("export_id")
    assert recovered.get("subject") == "dana"
    assert verify(artifact, wm) is True


def test_batch_exports_are_independent(sample_rows, fixed_now, valid_policy):
    requests = [
        {
            "export_id": "EXP-5001",
            "subject": "erin",
            "rows": sample_rows,
            "now": fixed_now,
        },
        {
            "export_id": "EXP-5002",
            "subject": "frank",
            "rows": sample_rows,
            "now": fixed_now,
        },
    ]

    result = export_batch(requests, valid_policy)

    assert len(result["exports"]) == 2
    assert result["exports"][0]["watermark"] != result["exports"][1]["watermark"]