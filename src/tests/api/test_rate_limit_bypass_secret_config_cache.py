"""Regression: the rate-limit bypass secret config is parsed once, not per request.

``get_user_info_from_request`` used to read ``rate_limiting.bypass_secret`` from
config on every request before comparing it with the client's
``X-RateLimit-Bypass`` header. That input is static at runtime; the derived
secret now lives in a version-keyed snapshot alongside the rest of the
middleware policy. These tests pin that two requests through the getter produce
exactly one config parse, and that the secret still gates the bypass.
"""

from typing import Optional

import pytest
from starlette.requests import Request

import utils.config as config
from src.api.middleware import policy_cache, rate_limiting


def _request(bypass: Optional[bytes] = None) -> Request:
    headers = []
    if bypass is not None:
        headers.append((b"x-ratelimit-bypass", bypass))
    scope = {
        "type": "http",
        "path": "/api/v1/users/@me",
        "method": "GET",
        "headers": headers,
        "query_string": b"",
        "client": ("127.0.0.1", 5555),
        "server": ("testserver", 80),
        "scheme": "http",
        "state": {},
    }
    return Request(scope)


@pytest.fixture(autouse=True)
def _no_self_test(monkeypatch):
    """Keep the self-test bypass out of these assertions."""
    monkeypatch.setattr(rate_limiting, "cached_is_self_test", lambda request: False)


def test_bypass_secret_parsed_once_across_two_requests(monkeypatch):
    policy_cache.clear_static_policy_cache()
    real_get = config.get
    parses = []

    def counting_get(key, default=None):
        if key == "rate_limiting":
            parses.append(key)
        return real_get(key, default)

    monkeypatch.setattr(config, "get", counting_get)
    try:
        rate_limiting.get_user_info_from_request(_request())
        rate_limiting.get_user_info_from_request(_request())
    finally:
        policy_cache.clear_static_policy_cache()

    # Before the fix this was two config parses (one per request).
    assert len(parses) == 1, f"expected one rate_limiting parse, got {len(parses)}"


def test_cached_secret_still_gates_bypass(monkeypatch):
    policy_cache.clear_static_policy_cache()
    real_get = config.get

    def fake_get(key, default=None):
        if key == "rate_limiting":
            return {"bypass_secret": "s3cr3t"}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)
    try:
        wrong = rate_limiting.get_user_info_from_request(_request(bypass=b"wrong"))
        right = rate_limiting.get_user_info_from_request(_request(bypass=b"s3cr3t"))
    finally:
        policy_cache.clear_static_policy_cache()

    assert wrong["is_internal"] is False
    assert right["is_internal"] is True
