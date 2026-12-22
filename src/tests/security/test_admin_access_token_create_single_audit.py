"""Creating an admin access token must write exactly one audit row.

``create_access_token`` called ``log_admin_mutation`` twice with the same
action/target, so every created token produced duplicate
``security.token.create`` rows in ``admin_audit_log`` -- an audit trail that
counts one privileged mutation twice. The route must record the creation once,
and only after the token was actually minted.

Run with::

    pytest -n 0 -q src/tests/security/test_admin_access_token_create_single_audit.py
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenCreateRequest

ADMIN_ID = 7331
TOKEN_ID = 42
MINTED_SECRET = "server-generated-access-token-secret"


def _build_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/security/access-tokens",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _fake_token():
    return SimpleNamespace(
        id=TOKEN_ID,
        token=MINTED_SECRET,
        name="audited-token",
        description=None,
        created_by=ADMIN_ID,
        created_at=1,
        first_used_at=None,
        last_used_at=None,
        last_used_ip_address=None,
        last_used_user_agent=None,
        last_used_path=None,
        expires_at=None,
        scope_mode="none",
        use_count_total=0,
        distinct_ip_count=0,
        denied_count_total=0,
        revoked=False,
        revoked_at=None,
        revoked_by=None,
    )


def _call_create(create, calls):
    from src.api.routes.admin import security as security_routes

    body = AccessTokenCreateRequest(
        name="audited-token", description="d", confirm_password="pw"
    )

    def _record(*args, **kwargs):
        calls.append((args, kwargs))
        return True

    with (
        patch.object(security_routes, "check_host_restriction"),
        patch.object(
            security_routes, "require_admin_permission", return_value=ADMIN_ID
        ),
        patch.object(security_routes, "_require_admin_reauth"),
        patch.object(security_routes, "log_admin_mutation", side_effect=_record),
        patch("src.core.auth.create_api_access_token", side_effect=create),
    ):
        response = asyncio.run(
            security_routes.create_access_token(_build_request(), body)
        )
    return response


def test_token_creation_audits_exactly_once():
    calls = []
    response = _call_create(lambda *a, **k: _fake_token(), calls)

    assert response.token == MINTED_SECRET
    assert len(calls) == 1, (
        "creating one access token must emit exactly one admin audit call, "
        f"got {calls!r}"
    )
    _args, kwargs = calls[0]
    assert kwargs["target_id"] == TOKEN_ID
    assert kwargs["details"] == {"name": "audited-token", "scope_mode": "none"}

    # The minted bearer secret never reaches the audit sink.
    assert MINTED_SECRET not in repr(calls)


def test_failed_token_creation_audits_nothing():
    calls = []

    def _boom(*args, **kwargs):
        raise ValueError("Token name already exists")

    with pytest.raises(HTTPException) as excinfo:
        _call_create(_boom, calls)

    assert excinfo.value.status_code == 409
    assert calls == [], "a refused creation must not be recorded as a mutation"
