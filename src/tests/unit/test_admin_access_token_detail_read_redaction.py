"""Regression: admin access-token detail reads redact stored free text on read.

``GET /admin/security/access-tokens/{token_id}`` serves the admin-supplied
token name/description, the client-controlled ``last_used_path`` /
``last_used_user_agent``, each scope value and each recent usage event's
``path`` / ``user_agent`` straight from storage through
``AccessTokenDetailResponse``. A historically-unredacted row can still carry
a pasted credential -- write-time scrubbing only protects rows written after
it landed. Pin read-time ``redact_secrets`` on those free-text fields so a
canary secret never reaches an authorized reviewer through this detail read.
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
_CANARY = f"label password={_SECRET}"


def _token():
    return SimpleNamespace(
        id=123,
        name=_CANARY,
        description=_CANARY,
        created_by=1,
        created_at=1700000000000,
        first_used_at=None,
        last_used_at=None,
        last_used_ip_address="1.2.3.4",
        last_used_user_agent=_CANARY,
        last_used_path=_CANARY,
        expires_at=None,
        scope_mode="custom",
        use_count_total=1,
        distinct_ip_count=1,
        denied_count_total=0,
        revoked=False,
        revoked_at=None,
        revoked_by=None,
    )


def _detail():
    return {
        "token": _token(),
        "scopes": [
            {
                "id": 1,
                "scope_type": "route",
                "value": _CANARY,
                "created_by": 1,
                "created_at": 1700000000000,
            }
        ],
        "recent_events": [
            {
                "id": 9,
                "used_at": 1700000000000,
                "ip_address": "1.2.3.4",
                "method": "GET",
                "path": _CANARY,
                "user_agent": _CANARY,
                "allowed": True,
                "scope_match": True,
                "reject_reason": None,
            }
        ],
        "top_ips": [],
        "top_paths": [],
        "total_events": 1,
        "distinct_ip_count": 1,
        "denied_count_total": 0,
    }


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, detail):
    monkeypatch.setattr(security, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(security, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(
        auth_core, "get_api_access_token_usage", lambda *a, **kw: detail
    )
    return asyncio.run(security.get_access_token_detail(_req(), 123))


def test_get_access_token_detail_redacts_stored_secrets_at_read_time(monkeypatch):
    detail = _detail()
    # Non-vacuity: the row really carries the canary in the free-text columns
    # this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in detail["token"].name
    assert _SECRET in detail["token"].description
    assert _SECRET in detail["token"].last_used_user_agent
    assert _SECRET in detail["token"].last_used_path
    assert _SECRET in detail["scopes"][0]["value"]
    assert _SECRET in detail["recent_events"][0]["path"]
    assert _SECRET in detail["recent_events"][0]["user_agent"]

    result = _call(monkeypatch, detail)

    # The row really came back (not vacuous), and no canary leaked anywhere.
    payload = json.dumps(result.model_dump())
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert result.access_token.name != _CANARY
    assert result.access_token.description != _CANARY
    assert result.access_token.last_used_user_agent != _CANARY
    assert result.access_token.last_used_path != _CANARY
    assert result.scopes[0].value != _CANARY
    assert result.recent_events[0].path != _CANARY
    assert result.recent_events[0].user_agent != _CANARY
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "label" in result.access_token.description
    # Non-free-text fields survive unchanged.
    assert result.access_token.id == "123"
    assert result.access_token.last_used_ip_address == "1.2.3.4"
    assert result.recent_events[0].ip_address == "1.2.3.4"
    assert result.recent_events[0].reject_reason is None
    assert result.scopes[0].scope_type == "route"


def test_access_token_detail_routes_through_redacting_serializers():
    """Structural ratchet: the handler must keep using scrubbed serializers."""
    src = inspect.getsource(security)
    assert "redact_secrets" in src
    for name in (
        "_serialize_access_token",
        "_serialize_access_token_scope",
        "_serialize_access_token_event",
    ):
        helper = inspect.getsource(getattr(security, name))
        assert "redact_secrets" in helper, name
    assert "_serialize_access_token_event" in inspect.getsource(
        security.get_access_token_detail
    )
