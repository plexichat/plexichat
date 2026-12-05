"""Duplicate Authorization headers must not drive a session refresh.

``AuthenticationMiddleware`` treats an ambiguous Authorization header as an
attack: two ``Authorization`` headers (or one comma-joined value) set
``scope['state']['auth_error'] = 'Multiple Authorization headers'`` and no
bearer identity is installed. ``POST /api/v1/auth/refresh`` does not use
``get_current_user`` -- it reads ``request.headers.get('Authorization')``
itself, which (Starlette `Headers.get`) returns ONLY THE FIRST value. The
route therefore rotated a token that the perimeter had explicitly refused to
validate: the validation boundary and the action disagreed on the same input.

Regression: the route applies the same fail-closed rule as the middleware and
refuses to rotate when the Authorization header is ambiguous.

Non-vacuity: ``test_duplicate_authorization_is_not_used`` fails on the
pre-fix route (``auth.refresh_session`` is called with the first value).
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _scope(headers):
    return {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/refresh",
        "headers": headers,
        "query_string": b"",
        "client": ("testclient", 50000),
        "scheme": "http",
        "server": ("testserver", 80),
        "state": {},
    }


def _drive_refresh(headers):
    """Call the real route with duplicate-safe inputs; record the rotation."""
    from src.api.routes.auth.sessions import refresh_session

    request = StarletteRequest(_scope(headers))
    fake_auth = MagicMock()
    fake_auth.refresh_session.return_value = "rotated-token"
    fake_auth.verify_token.return_value = SimpleNamespace(
        user_id=1,
        expires_at=None,
        account_locked=False,
        deletion_status="active",
    )
    fake_auth.get_user.return_value = SimpleNamespace(
        id=1,
        username="victim",
        email=None,
        avatar_url=None,
        created_at=1,
        email_verified=False,
        totp_enabled=False,
        age_verified=False,
        badges=[],
        deletion_status="active",
        deletion_at=None,
    )
    outcome = {"status": None, "rotated": False}
    with patch("src.api.routes.auth.sessions.api.get_auth", return_value=fake_auth):
        try:
            asyncio.run(refresh_session(request, Response()))
        except HTTPException as exc:
            outcome["status"] = exc.status_code
        outcome["rotated"] = fake_auth.refresh_session.called
    return outcome


def test_middleware_itself_rejects_ambiguous_authorization():
    """Pin the gate side of the divergence: the perimeter already fails closed."""
    from src.api.middleware.authentication import AuthenticationMiddleware

    async def inner(scope, receive, send):
        pass

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        pass

    scope = _scope(
        [
            (b"authorization", b"Bearer first"),
            (b"authorization", b"Bearer second"),
        ]
    )
    fake_auth = MagicMock()
    fake_auth.is_api_access_token_required.return_value = False
    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=fake_auth),
        patch("src.api.get_db", return_value=None),
    ):
        asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
    assert scope["state"]["auth_error"] == "Multiple Authorization headers"


def test_duplicate_authorization_is_not_used():
    """Two Authorization headers must never rotate a session (pre-fix fails)."""
    outcome = _drive_refresh(
        [
            (b"authorization", b"Bearer victim-token"),
            (b"authorization", b"Bearer attacker-token"),
        ]
    )
    assert outcome["rotated"] is False, "route used the first duplicate header"
    assert outcome["status"] == 401


def test_comma_joined_authorization_is_not_used():
    """The middleware also rejects one comma-joined header; mirror that here."""
    outcome = _drive_refresh(
        [(b"authorization", b"Bearer victim-token,Bearer attacker-token")]
    )
    assert outcome["rotated"] is False
    assert outcome["status"] == 401


def test_single_authorization_still_rotates():
    """Positive control: a single unambiguous bearer keeps working."""
    outcome = _drive_refresh([(b"authorization", b"Bearer victim-token")])
    assert outcome["rotated"] is True
    assert outcome["status"] is None
