"""One Request wrapper and one sanitized log path per HTTP request.

``AuthenticationMiddleware._process`` runs two HTTP stages: the self-test
probe and the bearer/cookie resolution. Each stage used to build its own
``Request(scope)`` -- rebuilding ``Headers`` from the raw header list -- and
call ``_safe_log_path`` again, re-splitting the path and rescanning its
segments for a byte-identical answer. The assertions here are scalar: one
wrapper, one path scan, one token verification, and no wrapper at all for a
WebSocket scope. Every security gate still runs on the shared wrapper.
"""

from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

import pytest

import src.api as api
from src.api.middleware import authentication as auth_module
from src.api.middleware.policy_cache import StaticPolicy

pytestmark = pytest.mark.unit


def _scope(
    path: str = "/api/v1/users/@me",
    headers: Optional[List[Tuple[bytes, bytes]]] = None,
) -> Dict[str, Any]:
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": headers or [],
        "query_string": b"",
        "client": ("127.0.0.1", 5555),
        "server": ("testserver", 80),
        "scheme": "http",
        "state": {},
    }


async def _drive(scope: Dict[str, Any]) -> List[Dict[str, Any]]:
    sent: List[Dict[str, Any]] = []

    async def app(inner_scope, receive, send):
        return None

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    await auth_module.AuthenticationMiddleware(app)(scope, receive, send)
    return sent


class _CountingRequest(auth_module.Request):
    created = 0

    def __init__(self, *args, **kwargs):
        type(self).created += 1
        super().__init__(*args, **kwargs)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Pin the routing policy and count Request constructions per test."""
    policy = StaticPolicy(
        api_prefix="/api/v1",
        public_endpoints=frozenset(),
        docs_path="",
        password_requirements_prefix="/api/v1/auth/password-requirements",
        webhook_execute_prefix="/api/v1/webhooks/",
    )
    monkeypatch.setattr(auth_module, "get_static_policy", lambda: policy)
    monkeypatch.setattr(auth_module, "get_admin_paths", lambda: ())
    monkeypatch.setattr(auth_module, "cached_is_self_test", lambda request: False)
    monkeypatch.setattr(api, "get_auth", lambda: _StubAuth())
    monkeypatch.setattr(api, "get_db", lambda: None)
    monkeypatch.setattr(_CountingRequest, "created", 0)
    monkeypatch.setattr(auth_module, "Request", _CountingRequest)
    yield


class _StubAuth:
    def is_api_access_token_required(self):
        return False

    def verify_token(self, token, ip_address=None, user_agent=None):
        return None


@pytest.mark.asyncio
async def test_one_request_wrapper_per_http_request():
    await _drive(_scope())
    assert _CountingRequest.created == 1


@pytest.mark.asyncio
async def test_one_safe_log_path_per_http_request(monkeypatch):
    scans: List[str] = []
    real = auth_module._safe_log_path

    def counting(scope, raw_path):
        scans.append(raw_path)
        return real(scope, raw_path)

    monkeypatch.setattr(auth_module, "_safe_log_path", counting)
    await _drive(_scope())
    assert scans == ["/api/v1/users/@me"]


@pytest.mark.asyncio
async def test_no_request_wrapper_for_websocket_scope():
    scope = _scope()
    scope["type"] = "websocket"
    await _drive(scope)
    assert _CountingRequest.created == 0


@pytest.mark.asyncio
async def test_bearer_user_still_resolved_once(monkeypatch):
    token_info = SimpleNamespace(user_id=7, token_type="user", permissions={})
    verified: List[str] = []

    class _Auth:
        def is_api_access_token_required(self):
            return False

        def verify_token(self, token, ip_address=None, user_agent=None):
            verified.append(token)
            return token_info

    monkeypatch.setattr(api, "get_auth", lambda: _Auth())

    scope = _scope(headers=[(b"authorization", b"Bearer abc123")])
    await _drive(scope)

    assert verified == ["abc123"]
    assert scope["state"]["user"] is token_info
