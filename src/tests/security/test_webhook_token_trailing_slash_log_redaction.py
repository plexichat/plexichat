"""Regression: a webhook token must not reach any log sink via a
trailing-slash (or empty-segment) path variant.

``POST /api/v1/webhooks/{webhook_id}/{token}`` carries a live webhook
secret in the URL path. ``_safe_log_path``'s no-route fallback used to
anchor on exact segment positions counted from the end of the raw
split, so ``.../{token}/`` (trailing slash) shifted every position by
one and the fallback returned the raw path verbatim. Pre-routing
loggers (``AuthenticationMiddleware``'s failed-auth line, which sees
no ``scope["route"]``) and the telemetry branch in
``LoggingMiddleware.send_wrapper`` (which submitted the raw path for
unmatched routes) then wrote the live token to their sinks.

These scalar tests pin the redactor itself and the middleware's two
sinks (access log + telemetry endpoint) for the trailing-slash shape.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from src.api.middleware.logging import LoggingMiddleware, _safe_log_path

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARYWEBHOOKSECRET987"
TRAILING_SLASH_PATH = f"/api/v1/webhooks/424242/{CANARY}/"
REDACTED = "/api/v1/webhooks/424242/{token}"


def test_safe_log_path_redacts_webhook_token_with_trailing_slash():
    result = _safe_log_path({}, TRAILING_SLASH_PATH)
    assert CANARY not in result, "webhook token leaked past the log redactor"
    assert result == REDACTED, f"expected redacted template, got: {result}"


def test_safe_log_path_redacts_webhook_token_with_empty_segment():
    # An empty segment before the token (double slash) shifted the
    # positional anchors just like a trailing slash did.
    result = _safe_log_path({}, f"/api/v1/webhooks/424242//{CANARY}")
    assert CANARY not in result, "webhook token leaked past the log redactor"
    assert result == REDACTED, f"expected redacted template, got: {result}"


def test_safe_log_path_leaves_non_credential_path_unchanged():
    # Control: ordinary paths are not rewritten by the credential rules.
    assert _safe_log_path({}, "/api/v1/users/424242/") == "/api/v1/users/424242/"


def _scope() -> dict:
    # Deliberately no "route": pre-routing loggers see the raw path.
    return {
        "type": "http",
        "method": "POST",
        "path": TRAILING_SLASH_PATH,
        "headers": [(b"host", b"testserver")],
        "client": ("127.0.0.1", 1234),
        "query_string": b"",
        "scheme": "http",
        "server": ("testserver", 80),
    }


async def _receive():
    return {"type": "http.request", "body": b"", "more_body": False}


async def _send(message):
    return None


async def _ok_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 404, "headers": []})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


def test_middleware_sinks_do_not_leak_trailing_slash_webhook_token():
    captured_logs: list[str] = []
    captured_endpoints: list[str] = []

    def _capture_telemetry(endpoint, *args, **kwargs):
        captured_endpoints.append(endpoint)

    with (
        patch("src.api.middleware.logging._log_info", side_effect=captured_logs.append),
        patch(
            "src.api.middleware.logging._log_warning",
            side_effect=captured_logs.append,
        ),
        patch(
            "src.api.middleware.logging._log_error", side_effect=captured_logs.append
        ),
        patch(
            "src.api.middleware.logging._submit_server_telemetry",
            side_effect=_capture_telemetry,
        ),
        # The telemetry branch resolves request metrics through
        # ``api.get_db()``; stub it to the no-DB metrics fallback so the
        # submission attempt is reached deterministically.
        patch("src.api.get_db", return_value=None),
    ):
        asyncio.run(LoggingMiddleware(_ok_app)(_scope(), _receive, _send))

    assert captured_logs, "middleware must emit an access log line"
    rendered_logs = "\n".join(captured_logs)
    assert CANARY not in rendered_logs, (
        "webhook token leaked into the access log: " + rendered_logs
    )
    assert captured_endpoints, "telemetry submission must be attempted for /api paths"
    rendered_endpoints = "\n".join(str(e) for e in captured_endpoints)
    assert CANARY not in rendered_endpoints, (
        "webhook token leaked into the telemetry endpoint: " + rendered_endpoints
    )
