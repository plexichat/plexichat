"""Regression: non-admin hash-status reads redact the stored block reason.

GET /media/hash/{hash}/status is any authenticated user's read of the
``media_blocked_hashes.reason`` column. The admin blocklist read already
redacts that free-text column, but this user-facing status read echoed it
verbatim, so a credential pasted into a legacy row leaked to any caller who
checked the hash. Pin read-time ``redact_secrets`` on the response schema.
"""

from __future__ import annotations

import inspect

import pytest

from src.api.schemas.media import HashStatusResponse

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-hash-reason"
_CANARY = f"Blocked for review api_key={_SECRET}"


def _status(**overrides):
    data = dict(hash_value="a" * 64, is_blocked=True, reason=_CANARY)
    data.update(overrides)
    return HashStatusResponse(**data)


def test_hash_status_reason_redacts_stored_secret_at_read_time():
    resp = _status()
    assert _SECRET in _CANARY  # non-vacuity
    assert (
        "[REDACTED]" in (resp.reason or "")
    ), "stored credential leaked via hash-status block reason"
    assert _SECRET not in (resp.reason or "")
    assert "Blocked for review" in (resp.reason or "")


def test_hash_status_reason_keeps_benign_text():
    resp = _status(reason="Auto-blocked by threshold")
    assert resp.reason == "Auto-blocked by threshold"


def test_hash_status_response_routes_through_redact_secrets():
    assert "redact_secrets" in inspect.getsource(HashStatusResponse)
