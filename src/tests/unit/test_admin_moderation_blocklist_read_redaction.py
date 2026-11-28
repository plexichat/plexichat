"""Regression: admin moderation blocklist reads redact stored free text on read.

``GET /admin/blocked-hashes`` and ``GET /admin/blocked-users`` served the stored
``reason`` (and the joined ``username`` for blocked users) straight from
``media_blocked_hashes``/``media_blocked_users``. Both are free text supplied by
a moderator and persisted verbatim; write-time scrubbing cannot clean rows
written before it landed, so a credential pasted into a reason reached any
admin holding the matching read grant. Pin read-time ``redact_secrets`` on each
free-text field so a canary secret never leaks through these listing reads.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.core.admin as admin_core
from src.api.routes.admin import moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the
# fixtures are genuinely leaky rather than bare random strings.
_CANARY_REASON = f"spam password={_SECRET}"
_CANARY_USERNAME = f"baduser token={_SECRET}"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _hash_row():
    return SimpleNamespace(
        hash_value="a" * 64,
        reason=_CANARY_REASON,
        blocked_at=1_700_000_000,
        blocked_by=123,
        auto_blocked=False,
        hash_type="sha256",
        phash_threshold=10,
    )


def _user_row():
    return SimpleNamespace(
        user_id=456,
        username=_CANARY_USERNAME,
        reason=_CANARY_REASON,
        blocked_at=1_700_000_001,
        blocked_by=123,
        expires_at=None,
    )


def _patch_gates(monkeypatch):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)


def test_blocked_hashes_redact_reason_at_read_time(monkeypatch):
    _patch_gates(monkeypatch)
    monkeypatch.setattr(admin_core, "get_blocked_hashes", lambda *a, **k: [_hash_row()])

    result = asyncio.run(moderation.get_blocked_hashes(_req(), limit=50, offset=0))

    # Non-vacuity: the row really carried the canary in a field this route serves.
    assert _SECRET in _CANARY_REASON
    assert len(result) == 1
    payload = json.dumps([r.model_dump() for r in result])
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert result[0].reason != _CANARY_REASON
    assert "spam" in result[0].reason
    # Non-free-text fields survive unchanged.
    assert result[0].hash_value == "a" * 64
    assert result[0].blocked_at == 1_700_000_000
    assert result[0].blocked_by == 123


def test_blocked_users_redact_reason_and_username_at_read_time(monkeypatch):
    _patch_gates(monkeypatch)
    monkeypatch.setattr(admin_core, "get_blocked_users", lambda *a, **k: [_user_row()])

    result = asyncio.run(moderation.get_blocked_users(_req(), limit=50, offset=0))

    assert _SECRET in _CANARY_REASON
    assert _SECRET in _CANARY_USERNAME
    assert len(result) == 1
    payload = json.dumps([r.model_dump() for r in result])
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert result[0].reason != _CANARY_REASON
    assert result[0].username != _CANARY_USERNAME
    assert "spam" in result[0].reason
    assert "baduser" in result[0].username
    # Non-free-text fields survive unchanged.
    assert result[0].user_id == "456"
    assert result[0].blocked_at == 1_700_000_001
    assert result[0].expires_at is None


def test_blocklist_handlers_route_free_text_through_redact_secrets():
    """Structural ratchet: the handlers must keep scrubbing these fields."""
    assert "redact_secrets(h.reason)" in inspect.getsource(
        moderation.get_blocked_hashes
    )
    src_users = inspect.getsource(moderation.get_blocked_users)
    assert "redact_secrets(u.reason)" in src_users
    assert "redact_secrets(u.username)" in src_users
