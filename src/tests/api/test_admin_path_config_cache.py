"""Regression: the admin path config is parsed once, not on every request.

``AuthenticationMiddleware`` used to read ``admin_ui.path`` from the config and
rebuild the prefix-scoped admin-path tuple for every request. That input is
static at runtime; the derived candidates now live in a version-keyed snapshot
alongside the rest of the routing policy. These tests pin that two requests
through the middleware produce exactly one config parse, and that the derived
paths still carry the configured and prefix-scoped forms.
"""

import pytest

import utils.config as config
from src.api.middleware import policy_cache
from src.api.middleware.authentication import AuthenticationMiddleware


def _scope(path: str = "/api/v1/users/@me") -> dict:
    return {
        "type": "http",
        "path": path,
        "method": "GET",
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 5555),
        "server": ("testserver", 80),
        "scheme": "http",
        "state": {},
    }


async def _drive_request() -> None:
    """Run AuthenticationMiddleware once; no credentials reach the DB."""

    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        return None

    await AuthenticationMiddleware(downstream)(_scope(), receive, send)


@pytest.mark.asyncio
async def test_admin_path_parsed_once_across_two_requests(monkeypatch):
    policy_cache.clear_static_policy_cache()
    real_get = config.get
    parses = []

    def counting_get(key, default=None):
        if key == "admin_ui":
            parses.append(key)
        return real_get(key, default)

    monkeypatch.setattr(config, "get", counting_get)
    monkeypatch.setattr("src.api.get_auth", lambda: None)
    try:
        await _drive_request()
        await _drive_request()
    finally:
        policy_cache.clear_static_policy_cache()

    # Before the fix this was two config parses (one per request).
    assert len(parses) == 1, f"expected one admin_ui parse, got {len(parses)}"


def test_admin_paths_keep_configured_and_prefixed_forms(monkeypatch):
    policy_cache.clear_static_policy_cache()
    real_get = config.get

    def fake_get(key, default=None):
        if key == "admin_ui":
            return {"path": "console"}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)
    try:
        paths = policy_cache.get_admin_paths()
    finally:
        policy_cache.clear_static_policy_cache()

    assert "/admin" in paths
    assert "/console" in paths
    assert "/api/v1/console" in paths
