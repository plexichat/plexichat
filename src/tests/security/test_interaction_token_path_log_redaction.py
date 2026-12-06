"""Regression: interaction tokens in callback paths must never reach the logs.

``POST /api/v1/applications/interactions/{interaction_token}/callback`` is an
anonymous endpoint whose interaction token is the only bearer credential the
caller presents.  AuthenticationMiddleware logs request paths BEFORE routing,
so ``scope["route"]`` is absent and ``_safe_log_path`` falls back to the raw
resolved path.  That fallback only knew about webhook tokens, invite codes and
push tokens, so a rejected/mutating callback wrote the live interaction token
verbatim to the access log (CWE-532) at INFO/WARNING/ERROR level.

Before the fix this test FAILS: the canary appears in the captured log line.
After the fix it passes with the redacted route template instead.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from src.api.middleware.logging import LoggingMiddleware, _safe_log_path

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARYINTERACTIONTOKEN987654"
RAW_PATH = f"/api/v1/applications/interactions/{CANARY}/callback"
REDACTED_TEMPLATE = "/api/v1/applications/interactions/{interaction_token}/callback"


def _scope() -> dict:
    # Deliberately no "route": AuthenticationMiddleware logs these paths before
    # routing, so no route-template metadata is available to the redactor.
    return {
        "type": "http",
        "method": "POST",
        "path": RAW_PATH,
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


async def _plain_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 204, "headers": []})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


def _run() -> list[str]:
    captured: list[str] = []
    with (
        patch("src.api.middleware.logging._log_info", side_effect=captured.append),
        patch("src.api.middleware.logging._log_warning", side_effect=captured.append),
        patch("src.api.middleware.logging._log_error", side_effect=captured.append),
    ):
        asyncio.run(LoggingMiddleware(_plain_app)(_scope(), _receive, _send))
    return captured


def test_interaction_token_is_not_written_to_access_log():
    captured = _run()

    assert captured, "middleware must emit an access log line"
    rendered = "\n".join(captured)
    assert CANARY not in rendered, "interaction token leaked into the access log"
    assert REDACTED_TEMPLATE in rendered, (
        "access log should use a redacted template instead of the raw token "
        f"path (non-vacuous check that a normalized line was emitted): {rendered}"
    )


def test_safe_log_path_masks_interaction_token_without_route_metadata():
    # Root-cause assertion: the redactor itself must fail closed for this
    # credential-bearing path shape when routing metadata is unavailable.
    assert _safe_log_path({}, RAW_PATH) == REDACTED_TEMPLATE
