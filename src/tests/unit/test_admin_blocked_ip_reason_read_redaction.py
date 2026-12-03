"""Regression: admin blocked-IP reads redact the stored free-text reason.

``GET /admin/security/blocked-ips`` served each ``auth_ip_blacklist.reason``
straight through ``BlockedIPResponse``. The core blacklist deliberately stores
and decrypts that admin-supplied text verbatim (it only keeps it out of the
application log, because a credential pasted into a ban reason can carry a
secret). A historical row therefore reached an authorized reviewer with the
raw credential intact. Pin read-time ``redact_secrets`` on that field so a
canary secret never leaks through this listing read.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.core.auth as auth_core
from src.api.routes.admin import security

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixture is genuinely leaky rather than a bare random string.
_CANARY = f"ban reason password={_SECRET}"


def _row():
    return {
        "ip_address": "203.0.113.9",
        "reason": _CANARY,
        "blocked_at": 1700000000000,
        "blocked_by": 123,
        "expires_at": None,
    }


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, rows):
    monkeypatch.setattr(security, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(security, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(auth_core, "get_blocked_ips", lambda **kw: rows)
    return asyncio.run(security.get_blocked_ips(_req(), limit=50, offset=0))


def test_get_blocked_ips_redacts_stored_reason_at_read_time(monkeypatch):
    rows = [_row()]
    # Non-vacuity: the row really carries the canary in the free-text field
    # this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in rows[0]["reason"]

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
    assert result[0].ip_address == "203.0.113.9"
    assert result[0].blocked_by == "123"
    assert result[0].blocked_at == 1700000000000
    assert result[0].expires_at is None


def test_get_blocked_ips_routes_through_redacting_serializer():
    """Structural ratchet: the handler must keep scrubbing the reason field."""
    src = inspect.getsource(security.get_blocked_ips)
    assert "redact_secrets" in src
    assert "_BLOCKED_IP_TEXT_FIELDS" in src
