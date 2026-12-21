"""HTTP error body contract.

``docs/errors.md`` promises one standard envelope for API failures::

    {"error": {"code": <HTTP status>, "message": <client-safe string>}}

with a small set of documented variants (version negotiation's string codes
plus update fields, ``SecurityRejection``'s ``reason``/``field``, and the rate
limiter's flat 429 body).

The existing tests cover individual routes or individual redaction helpers.
This module pins the contract at the two boundaries every error crosses:
``setup_exception_handlers`` (the registered handlers the app actually
installs) and ``ErrorHandlingMiddleware`` (the ASGI wrapper documented in
``docs/errors.md``).  It asserts that:

* every class in ``ERROR_MAPPINGS`` yields its documented status and exactly
  the two-field envelope, with no exception text in the body;
* the same failure raised from two different routes yields the same status
  and the same body;
* an ``HTTPException`` detail is either a documented variant or is normalised
  into the standard envelope: ``error`` is always a JSON object, ``error.code``
  is always present, an *integer* code always equals the HTTP status (string
  codes are reserved for the documented version variants), and ``message`` is
  always a string -- never a Python ``repr`` of a dict/list detail;
* default router failures (404/405), validation failures (400) and unmapped
  exceptions (500) stay on the standard envelope.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from src.api.middleware.error_handling import (
    ERROR_MAPPINGS,
    GENERIC_ERROR_MESSAGES,
    ErrorHandlingMiddleware,
    setup_exception_handlers,
)

pytestmark = [pytest.mark.unit, pytest.mark.api]

# Detail that would be damaging if any layer echoed it verbatim.
SECRET_DETAIL = (
    "postgres://user:s3cret@db:5432/internal SELECT * FROM users "
    "/var/lib/plexichat/db.sqlite3"
)
LEAK_MARKERS = ("s3cret", "postgres://", "/var/lib", "SELECT")


def _exc_type(name: str) -> type[Exception]:
    """Build an exception class with ``name`` (mapping is name-based)."""
    cls = type(name, (Exception,), {})
    cls.__module__ = "src.core.contract_probe"
    return cls


def _client(routes: dict[str, Callable[[], BaseException]]) -> TestClient:
    """Bare app with the production exception handlers and raising routes."""
    app = FastAPI()
    setup_exception_handlers(app)
    for path, factory in routes.items():

        async def endpoint(factory: Callable[[], BaseException] = factory):
            raise factory()

        app.add_api_route(path, endpoint, methods=["GET"])
    return TestClient(app, raise_server_exceptions=False)


def _assert_standard_envelope(response, expected_status: int) -> dict[str, Any]:
    """Assert the exact two-field envelope and return ``body["error"]``."""
    assert response.status_code == expected_status
    body = response.json()
    assert set(body) == {"error"}, body
    error = body["error"]
    assert isinstance(error, dict), error
    assert set(error) == {"code", "message"}, error
    assert error["code"] == expected_status
    assert isinstance(error["code"], int) and not isinstance(error["code"], bool)
    assert isinstance(error["message"], str) and error["message"]
    return error


@pytest.fixture(scope="module")
def mapped_client() -> TestClient:
    """One route per ``ERROR_MAPPINGS`` class, twice, to compare routes."""
    routes: dict[str, Callable[[], BaseException]] = {}
    for name in ERROR_MAPPINGS:
        for prefix in ("a", "b"):
            routes[f"/{prefix}/{name}"] = lambda name=name: _exc_type(name)(
                SECRET_DETAIL
            )
    return _client(routes)


@pytest.mark.parametrize("exc_name,expected_status", sorted(ERROR_MAPPINGS.items()))
def test_mapped_exception_uses_documented_envelope(
    mapped_client: TestClient, exc_name: str, expected_status: int
) -> None:
    response = mapped_client.get(f"/a/{exc_name}")
    error = _assert_standard_envelope(response, expected_status)
    assert error["message"] == GENERIC_ERROR_MESSAGES[exc_name]
    for marker in LEAK_MARKERS:
        assert marker not in response.text


@pytest.mark.parametrize("exc_name", sorted(ERROR_MAPPINGS))
def test_same_failure_same_body_across_routes(
    mapped_client: TestClient, exc_name: str
) -> None:
    first = mapped_client.get(f"/a/{exc_name}")
    second = mapped_client.get(f"/b/{exc_name}")
    assert first.status_code == second.status_code
    assert first.json() == second.json()
    assert first.headers.get("content-type") == second.headers.get("content-type")


# (label, exception factory, expected status, expected error.code)
HTTP_EXCEPTION_CASES: list[tuple[str, Callable[[], HTTPException], int, Any]] = [
    ("string-detail", lambda: HTTPException(403, "plain detail"), 403, 403),
    (
        "standard-dict",
        lambda: HTTPException(
            404, {"error": {"code": 404, "message": "missing resource"}}
        ),
        404,
        404,
    ),
    (
        # Documented variant: string code plus update fields must survive.
        "version-outdated",
        lambda: HTTPException(
            426,
            {
                "error": {
                    "code": "VERSION_OUTDATED",
                    "message": "Please update",
                    "client_version": "0.9.0a1",
                    "min_version": "1.0.0a1",
                    "update_url": None,
                }
            },
        ),
        426,
        "VERSION_OUTDATED",
    ),
    (
        "version-invalid-format",
        lambda: HTTPException(
            400,
            {
                "error": {
                    "code": "INVALID_VERSION_FORMAT",
                    "message": "Invalid version format",
                    "client_version": "not-a-version",
                }
            },
        ),
        400,
        "INVALID_VERSION_FORMAT",
    ),
    # Malformed variants: normalised instead of passed through raw.
    ("bare-error", lambda: HTTPException(400, {"error": "bare"}), 400, 400),
    (
        "missing-code",
        lambda: HTTPException(400, {"error": {"message": "no code"}}),
        400,
        400,
    ),
    (
        "mismatched-int-code",
        lambda: HTTPException(409, {"error": {"code": 400, "message": "wrong"}}),
        409,
        409,
    ),
    (
        "bool-code",
        lambda: HTTPException(400, {"error": {"code": True, "message": "bool"}}),
        400,
        400,
    ),
    (
        "non-error-dict",
        lambda: HTTPException(400, {"message": "just a message"}),
        400,
        400,
    ),
    ("list-detail", lambda: HTTPException(400, ["a", "b"]), 400, 400),
]


def test_http_exception_cases_are_unique() -> None:
    labels = [case[0] for case in HTTP_EXCEPTION_CASES]
    assert len(labels) == len(set(labels))


@pytest.fixture(scope="module")
def http_exception_client() -> TestClient:
    return _client(
        {f"/{label}": factory for label, factory, _s, _c in HTTP_EXCEPTION_CASES}
    )


@pytest.mark.parametrize(
    "label,expected_status,expected_code",
    [(label, status, code) for label, _f, status, code in HTTP_EXCEPTION_CASES],
)
def test_http_exception_body_is_documented_variant_or_envelope(
    http_exception_client: TestClient,
    label: str,
    expected_status: int,
    expected_code: Any,
) -> None:
    response = http_exception_client.get(f"/{label}")
    assert response.status_code == expected_status
    body = response.json()
    assert set(body) == {"error"}
    error = body["error"]
    assert isinstance(error, dict), error
    assert "code" in error and "message" in error
    assert error["code"] == expected_code
    assert isinstance(error["message"], str) and error["message"]
    # No Python repr of the original detail may survive as the message.
    assert not error["message"].startswith(("{", "[", "(")), error["message"]
    for marker in LEAK_MARKERS:
        assert marker not in response.text


def test_http_exception_variant_keeps_extra_fields(http_exception_client: TestClient):
    error = http_exception_client.get("/version-outdated").json()["error"]
    assert error["client_version"] == "0.9.0a1"
    assert error["min_version"] == "1.0.0a1"
    assert "update_url" in error


def test_http_exception_int_code_always_matches_status(
    http_exception_client: TestClient,
):
    for label, _factory, status, _code in HTTP_EXCEPTION_CASES:
        error = http_exception_client.get(f"/{label}").json()["error"]
        if isinstance(error["code"], int) and not isinstance(error["code"], bool):
            assert error["code"] == status, label


def test_sql_like_message_is_sanitised() -> None:
    client = _client(
        {
            "/sql": lambda: HTTPException(
                400, {"error": {"code": 400, "message": "SELECT * FROM users"}}
            )
        }
    )
    error = _assert_standard_envelope(client.get("/sql"), 400)
    assert error["message"] == "Invalid request"


def test_unknown_route_is_standard_envelope() -> None:
    client = _client({})
    error = _assert_standard_envelope(client.get("/does-not-exist"), 404)
    assert error["message"] == "Not Found"


def test_method_not_allowed_keeps_allow_header() -> None:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/only-get")
    async def only_get():
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/only-get")
    _assert_standard_envelope(response, 405)
    assert "GET" in response.headers["allow"]


def test_validation_error_is_400_envelope() -> None:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.post("/items")
    async def items(count: int):
        return {"count": count}

    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/items", params={"count": "not-an-int"})
    error = _assert_standard_envelope(response, 400)
    assert error["message"] == "Request validation failed"
    assert "not-an-int" not in response.text


def test_unmapped_exception_is_generic_500() -> None:
    def boom():
        raise RuntimeError(SECRET_DETAIL)

    client = _client({"/boom": boom})
    response = client.get("/boom")
    error = _assert_standard_envelope(response, 500)
    assert error["message"] == "Internal server error"
    for marker in LEAK_MARKERS:
        assert marker not in response.text


# --- ASGI middleware parity -------------------------------------------------
# ``ErrorHandlingMiddleware`` duplicates the HTTPException normalisation of
# the registered handlers. Drive it directly (as ``test_error_redaction``
# does) so both layers are held to the same body contract.


def _run_middleware(exc: BaseException) -> tuple[int, dict[str, Any]]:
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
    return start["status"], json.loads(body)


@pytest.mark.parametrize("label", [label for label, _f, _s, _c in HTTP_EXCEPTION_CASES])
def test_middleware_and_handlers_agree_on_http_exception_body(
    http_exception_client: TestClient, label: str
) -> None:
    factory = dict(
        (case_label, case_factory)
        for case_label, case_factory, _s, _c in HTTP_EXCEPTION_CASES
    )[label]
    handler_response = http_exception_client.get(f"/{label}")
    middleware_status, middleware_body = _run_middleware(factory())
    assert middleware_status == handler_response.status_code
    assert middleware_body == handler_response.json()
