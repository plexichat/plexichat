"""Regression: a claimed ``Sec-Fetch-Site: same-origin`` must not waive the
Origin/Referer allowlist on cookie-authenticated state changes.

Fetch metadata is a browser hint, not a credential. It is absent for
non-browser clients and can be supplied by a header-rewriting proxy or a
server-side caller. Trusting it as a blanket CSRF waiver let a mutating
request carrying an attacker-chosen ``Origin``/``Referer`` outside the CORS
allowlist still authenticate from the victim's cookie. Any presented
Origin/Referer must now match the exact allowlist in every case.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.middleware import policy_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _run(extra_headers, method="POST", path="/api/v1/foo"):
    from src.api.middleware.authentication import AuthenticationMiddleware

    # Every cookie-authenticated mutation must carry the custom marker: fetch
    # metadata may only DENY, never GRANT. Supplying it here makes the cases
    # below exercise the Origin/Referer binding rather than the marker gate.
    headers = [
        (b"host", b"testserver"),
        (b"cookie", b"plexichat_token=abc123"),
        (b"x-plexichat-request", b"1"),
    ]
    headers.extend(extra_headers)
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
        "query_string": b"",
        "client": ("testclient", 50000),
        "scheme": "http",
        "server": ("testserver", 80),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        pass

    async def inner(scope, receive_, send_):
        await send_({"type": "http.response.start", "status": 200, "headers": []})

    fake_auth = MagicMock()
    fake_auth.verify_token.return_value = SimpleNamespace(user_id=7)
    fake_auth.is_api_access_token_required.return_value = False
    # Host ``testserver`` is the allowlisted origin these cases present; the
    # CORS allowlist is version-cached, so drop the snapshot before patching.
    policy_cache.clear_static_policy_cache()
    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=fake_auth),
        patch("src.api.get_db", return_value=None),
        patch(
            "utils.config.get",
            lambda key, *a, **k: (
                {"cors_origins": ["http://testserver"]} if key == "api" else {}
            ),
        ),
    ):
        asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
    return scope, fake_auth


def _allowed(headers):
    from src.api.routes.auth.sessions import _cookie_csrf_allowed

    req = type("_Req", (), {"headers": headers})()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "utils.config.get",
            lambda key, *a, **k: (
                {"cors_origins": ["http://testserver"]} if key == "api" else {}
            ),
        )
        return _cookie_csrf_allowed(req)


def test_sameorigin_hint_with_forged_origin_is_rejected():
    scope, fake_auth = _run(
        [(b"sec-fetch-site", b"same-origin"), (b"origin", b"https://evil.example")]
    )
    assert scope["state"]["auth_error"] == "CSRF validation failed"
    fake_auth.verify_token.assert_not_called()


def test_sameorigin_hint_with_forged_referer_is_rejected():
    scope, fake_auth = _run(
        [
            (b"sec-fetch-site", b"same-origin"),
            (b"referer", b"https://evil.example/path"),
        ]
    )
    assert scope["state"]["auth_error"] == "CSRF validation failed"
    fake_auth.verify_token.assert_not_called()


def test_sameorigin_hint_without_origin_still_allowed():
    scope, fake_auth = _run([(b"sec-fetch-site", b"same-origin")])
    assert "auth_error" not in scope["state"]
    fake_auth.verify_token.assert_called_once()


def test_sameorigin_hint_with_allowlisted_origin_still_allowed():
    scope, fake_auth = _run(
        [(b"sec-fetch-site", b"same-origin"), (b"origin", b"http://testserver")]
    )
    assert "auth_error" not in scope["state"]
    fake_auth.verify_token.assert_called_once()


def test_refresh_helper_sameorigin_hint_with_forged_origin_rejected():
    assert (
        _allowed({"Sec-Fetch-Site": "same-origin", "Origin": "https://evil.example"})
        is False
    )


def test_refresh_helper_sameorigin_hint_without_origin_allowed():
    assert _allowed({"Sec-Fetch-Site": "same-origin"}) is True
