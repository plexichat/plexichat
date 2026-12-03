"""Regression: admin banned-username reads redact the stored free-text reason.

``GET /admin/security/banned-usernames`` served each
``username_blacklist.reason`` straight through ``BannedUsernameResponse``. The
core blacklist stores that admin-supplied text verbatim (it is deliberately
kept out of the application log because a credential pasted into a ban reason
can carry a secret). A historical row therefore reached an authorized reviewer
with the raw credential intact. Pin read-time ``redact_secrets`` on that field
so a canary secret never leaks through this listing read.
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
from src.api.routes.admin import security

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the
# fixture is genuinely leaky rather than a bare random string.
_CANARY = f"ban reason password={_SECRET}"
_TS = "2026-01-01T00:00:00+00:00"


def _row():
    return SimpleNamespace(
        id=7,
        pattern="bad-*",
        is_regex=False,
        reason=_CANARY,
        created_by=123,
        created_at=_TS,
    )


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, rows):
    monkeypatch.setattr(security, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(security, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(admin_core, "get_banned_usernames", lambda **kw: rows)
    return asyncio.run(security.get_banned_usernames(_req(), limit=50, offset=0))


def test_get_banned_usernames_redacts_stored_reason_at_read_time(monkeypatch):
    rows = [_row()]
    # Non-vacuity: the row really carries the canary in the free-text field
    # this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in rows[0].reason

    result = _call(monkeypatch, rows)

    # The row really came back (not vacuous), and no canary leaked anywhere.
    assert len(result) == 1
    payload = json.dumps([r.model_dump() for r in result])
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert result[0].reason != _CANARY
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "ban reason" in result[0].reason
    # Non-free-text fields survive unchanged.
    assert result[0].id == 7
    assert result[0].pattern == "bad-*"
    assert result[0].is_regex is False
    assert result[0].created_at == _TS


def test_get_banned_usernames_routes_through_redacting_serializer():
    """Structural ratchet: the handler must keep scrubbing the reason field."""
    src = inspect.getsource(security.get_banned_usernames)
    assert "redact_secrets" in src
    assert "_BANNED_USERNAME_TEXT_FIELDS" in src
