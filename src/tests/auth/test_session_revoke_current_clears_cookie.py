"""Regression: revoking the caller's OWN session must clear the session cookie.

``DELETE /auth/sessions/{id}`` may target the very session that authenticated
the request. Unlike ``/auth/logout`` and ``/auth/sessions/revoke-all`` that
path used to leave the HttpOnly cookie in the browser jar, and the
rolling-cookie middleware then re-issued the just-revoked token with a fresh
Max-Age on the same response. Revoking ANOTHER device must not touch this
browser's cookie.
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import Response

from src.api.routes.auth import sessions as sessions_routes
from src.api.routes.auth.cookies import session_cookie_secure

pytestmark = [pytest.mark.security, pytest.mark.unit]

UID = 515101
CURRENT_SID = 900101
OTHER_SID = 900102


class _Auth:
    def __init__(self):
        self.revoked = []

    def revoke_session(self, uid, sid):
        self.revoked.append((uid, sid))
        return True

    def verify_user_password(self, uid, password):
        # Step-up gate (pinned in test_user_credential_session_stepup.py).
        return True


def _principal():
    return SimpleNamespace(user_id=UID, session_id=CURRENT_SID, token_type="user")


def _run(monkeypatch, session_id):
    auth = _Auth()
    monkeypatch.setattr(sessions_routes.api, "get_auth", lambda: auth)
    response = Response()

    async def _main():
        await sessions_routes.revoke_session(
            session_id,
            _principal(),
            response,
            SimpleNamespace(confirm_password="pw"),
        )

    asyncio.run(_main())
    return auth, response


def _cookie_header(response):
    return (response.headers.get("set-cookie") or "").lower()


def test_revoking_current_session_clears_cookie(monkeypatch):
    auth, response = _run(monkeypatch, CURRENT_SID)

    assert auth.revoked == [(UID, CURRENT_SID)]
    header = _cookie_header(response)
    assert header.startswith("plexichat_token="), header
    assert "max-age=0" in header, header
    assert "path=/" in header, header
    assert "httponly" in header, header
    assert "samesite=lax" in header, header
    assert ("secure" in header) is session_cookie_secure(), header


def test_revoking_other_session_keeps_cookie(monkeypatch):
    auth, response = _run(monkeypatch, OTHER_SID)

    assert auth.revoked == [(UID, OTHER_SID)]
    assert "set-cookie" not in response.headers
