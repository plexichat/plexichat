"""Database pool exhaustion must surface as a retryable 503, never a 500.

``ConnectionPool.get_connection`` raises ``PoolExhaustedError`` when every
connection is checked out past the acquire deadline. It subclasses
``TimeoutError`` (so existing callers and the connection layer's exhaustion
classifier keep working) but carries its own type so the HTTP layer can map
it to 503 + ``Retry-After``: the request never ran, and a later attempt can
succeed once a connection is returned.

A plain ``TimeoutError`` (socket timeout, unrelated deadline) must stay a
generic 500 -- the mapping is specific to pool exhaustion, not to every
timeout.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.middleware.error_handling import (
    GENERIC_ERROR_MESSAGES,
    POOL_EXHAUSTED_RETRY_AFTER_SECONDS,
    ErrorHandlingMiddleware,
    setup_exception_handlers,
)
from src.core.database.engines.pool import ConnectionPool, PoolExhaustedError

pytestmark = [pytest.mark.unit, pytest.mark.api]

EXPECTED_BODY = {
    "error": {
        "code": 503,
        "message": GENERIC_ERROR_MESSAGES["PoolExhaustedError"],
    }
}


def _exhausted_pool_error() -> PoolExhaustedError:
    """Produce the real exception from a saturated one-connection pool."""
    pool = ConnectionPool(lambda: object(), min_size=1, max_size=1)
    held = pool.get_connection(timeout=1)
    try:
        pool.get_connection(timeout=0.05)
    except PoolExhaustedError as exc:
        error = exc
    else:  # pragma: no cover - the pool must not hand out a second connection
        raise AssertionError("second checkout on a one-connection pool succeeded")
    finally:
        pool.return_connection(held)
    return error


def _run_middleware(exc: BaseException) -> tuple[int, dict[str, Any], dict[str, str]]:
    messages: list[dict[str, Any]] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    async def inner(_scope, _receive, _send):
        raise exc

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/contract",
        "headers": [(b"host", b"testserver")],
        "client": ("testclient", 50000),
        "query_string": b"",
        "scheme": "http",
        "server": ("testserver", 80),
    }
    asyncio.run(ErrorHandlingMiddleware(inner)(scope, receive, send))
    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    headers = {
        key.decode().lower(): value.decode() for key, value in start.get("headers", [])
    }
    return start["status"], json.loads(body), headers


def test_pool_exhaustion_is_503_with_retry_after():
    status, body, headers = _run_middleware(_exhausted_pool_error())

    assert status == 503
    assert body == EXPECTED_BODY
    assert headers.get("retry-after") == str(POOL_EXHAUSTED_RETRY_AFTER_SECONDS)


def test_pool_exhaustion_through_registered_handler():
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/exhausted")
    async def exhausted():  # pragma: no cover - always raises
        raise _exhausted_pool_error()

    response = TestClient(app, raise_server_exceptions=False).get("/exhausted")

    assert response.status_code == 503
    assert response.json() == EXPECTED_BODY
    assert response.headers.get("retry-after") == str(
        POOL_EXHAUSTED_RETRY_AFTER_SECONDS
    )


def test_unrelated_timeout_stays_generic_500():
    status, body, headers = _run_middleware(TimeoutError("socket timed out"))

    assert status == 500
    assert body == {"error": {"code": 500, "message": "Internal server error"}}
    assert "retry-after" not in headers


def test_pool_exhaustion_is_still_a_timeout():
    """Existing ``except TimeoutError`` callers keep working unchanged."""
    assert issubclass(PoolExhaustedError, TimeoutError)
    assert isinstance(_exhausted_pool_error(), TimeoutError)
