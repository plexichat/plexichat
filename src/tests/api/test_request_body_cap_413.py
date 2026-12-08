"""The streaming body cap must answer 413 on every read path.

``MaxBodySizeMiddleware`` enforces the configured cap on bytes actually
consumed from ``receive()``, the only bound that also covers chunked transfer
encoding and lying Content-Length headers. When the cap trips,
``BaseHTTPMiddleware`` hands the exception to the middleware inside an anyio
task-group ``ExceptionGroup``, and FastAPI's body parser collapses anything that
is not an ``HTTPException`` into a generic 400. Both used to hide the cap: an
oversized chunked JSON body returned 500 and an oversized chunked multipart
upload returned 400, while a declared Content-Length returned 413.

The shared app is rebuilt for these tests with a 1 KiB cap so the oversized
bodies stay tiny.
"""

from __future__ import annotations

import dataclasses

import pytest

pytestmark = [pytest.mark.api, pytest.mark.security]


@pytest.fixture
def tiny_body_cap(monkeypatch):
    """Rebuild the shared test app with a 1 KiB request-body cap."""
    import src.api.app as app_module
    from src.api.config import get_api_config
    from src.tests._conftest import api_fixtures

    config = dataclasses.replace(get_api_config(), max_request_body_size=1024)
    monkeypatch.setattr(app_module, "get_api_config", lambda: config)
    api_fixtures._APP_CACHE.clear()
    yield 1024
    # Never leave the tiny-cap app cached for the next test in this worker.
    api_fixtures._APP_CACHE.clear()


def _oversized_chunks():
    yield b'{"username": "'
    yield b"x" * 2048
    yield b'", "password": "wrong"}'


def test_chunked_json_body_over_cap_is_413(tiny_body_cap, test_client):
    response = test_client.post(
        "/api/v1/auth/login",
        content=_oversized_chunks(),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413, response.text[:300]
    error = response.json()["error"]
    assert error["code"] == 413
    assert error["max_bytes"] == tiny_body_cap


def test_declared_body_over_cap_is_413(tiny_body_cap, test_client):
    # The Content-Length fast path keeps the same canonical envelope after the
    # streaming path was reworked.
    response = test_client.post(
        "/api/v1/auth/login",
        content=b"x" * 2048,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413, response.text[:300]
    assert response.json()["error"]["max_bytes"] == tiny_body_cap


def test_chunked_multipart_body_over_cap_is_413(
    tiny_body_cap, test_client, test_user_with_token
):
    boundary = "bodycapprobe"
    token = test_user_with_token["token"]

    def multipart():
        yield (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="a.png"\r\n'
            "Content-Type: image/png\r\n\r\n"
        ).encode()
        yield b"x" * 2048
        yield f"\r\n--{boundary}--\r\n".encode()

    response = test_client.post(
        "/api/v1/avatars/users/@me",
        content=multipart(),
        headers={
            "content-type": f"multipart/form-data; boundary={boundary}",
            "Authorization": f"Bearer {token}",
        },
    )
    assert response.status_code == 413, response.text[:300]


def test_chunked_json_body_within_cap_reaches_the_endpoint(tiny_body_cap, test_client):
    # Non-vacuous control: a small chunked body is not rejected by the cap; the
    # login endpoint answers for the bad credentials instead.
    response = test_client.post(
        "/api/v1/auth/login",
        content=iter([b'{"username": "nobody", "password": "wrong"}']),
        headers={"content-type": "application/json"},
    )
    assert response.status_code != 413, response.text[:300]
