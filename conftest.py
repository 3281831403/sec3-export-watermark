"""Shared fixtures for the public test suite."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture
def fixed_now() -> datetime:
    return datetime(2026, 11, 19, 10, 20, 30, tzinfo=timezone.utc)


@pytest.fixture
def sample_rows() -> list[dict]:
    return [
        {"id": 1, "account": "A-100", "amount": 12.5, "note": "north"},
        {"id": 2, "account": "A-200", "amount": 7.0, "note": "south"},
    ]


@pytest.fixture
def valid_policy() -> dict:
    return {
        "unique_id": True,
        "binding": True,
        "random": True,
        "tamper_evident": True,
    }