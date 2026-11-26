"""Regression: the CSRF CORS allowlist config is parsed once, not per request.

``AuthenticationMiddleware._origin_allowed`` used to read ``api.cors_origins``
from config on every cookie-authenticated mutating request before matching the
presented Origin/Referer. That input is static at runtime; the derived allowlist
now lives in a version-keyed snapshot alongside the rest of the middleware
policy. These tests pin that two requests through the gate produce exactly one
config parse, and that an unchanged allowlist still gates the exact match.
"""

import pytest

import utils.config as config
from src.api.config import get_api_config
from src.api.middleware import policy_cache
from src.api.middleware.authentication import AuthenticationMiddleware


class _Req:
    """Minimal header mapping for the static gate helper."""

    def __init__(self, headers):
        self.headers = headers


def test_cors_origins_parsed_once_across_two_requests(monkeypatch):
    policy_cache.clear_static_policy_cache()
    # Warm the API-config snapshot so its version check cannot read config
    # while we count; the CORS snapshot is the one that must collapse to a read.
    get_api_config()
    real_get = config.get
    parses = []

    def counting_get(key, default=None):
        if key == "api":
            parses.append(key)
        return real_get(key, default)

    monkeypatch.setattr(config, "get", counting_get)
    try:
        AuthenticationMiddleware._origin_allowed(_Req({"Origin": "http://testserver"}))
        AuthenticationMiddleware._origin_allowed(_Req({"Origin": "http://testserver"}))
    finally:
        policy_cache.clear_static_policy_cache()

    # Before the fix this was two api config parses (one per request).
    assert len(parses) == 1, f"expected one api parse, got {len(parses)}"


def test_cached_origins_still_gate_exact_match(monkeypatch):
    policy_cache.clear_static_policy_cache()
    real_get = config.get

    def fake_get(key, default=None):
        if key == "api":
            return {"cors_origins": ["https://allowed.example"]}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)
    try:
        allowed = AuthenticationMiddleware._origin_allowed(
            _Req({"Origin": "https://allowed.example"})
        )
        denied = AuthenticationMiddleware._origin_allowed(
            _Req({"Origin": "https://evil.example"})
        )
    finally:
        policy_cache.clear_static_policy_cache()

    assert allowed is True
    assert denied is False
