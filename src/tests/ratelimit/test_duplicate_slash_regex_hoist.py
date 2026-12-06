"""Regression: duplicate-slash normalization in rate-limit route extraction
compiles its invariant regex once at import, not once per request.

``extract_route_info`` runs for every rate-limited request (frequently twice:
once in the auth middleware and once in the limiter). It used to call
``re.sub(r"/{2,}", "/", path)`` inline, which re-entered ``re._compile`` on
each call even on a cache hit. The pattern and flags never vary, so a
module-level compiled pattern makes the hot path a direct ``Pattern.sub``.

The test spies on ``re._compile`` -- the single chokepoint shared by
``re.compile`` and module-level ``re.sub`` -- while reloading the middleware:
exactly one compilation of the exact pattern at import, zero across repeated
invocations. Scalar assertions pin the resulting routes so the rewrite cannot
change behaviour.
"""

from __future__ import annotations

import importlib
import re

from src.core.ratelimit import middleware as mw


DUPLICATE_SLASH_PATTERN = r"/{2,}"


def test_duplicate_slash_pattern_compiled_once_at_import_and_reused_per_request(
    monkeypatch,
):
    calls: list[tuple[str, int]] = []
    original = re._compile

    def spy(pattern, flags=0, *args, **kwargs):
        if pattern == DUPLICATE_SLASH_PATTERN:
            calls.append((pattern, flags))
        return original(pattern, flags, *args, **kwargs)

    monkeypatch.setattr(re, "_compile", spy)
    try:
        importlib.reload(mw)

        assert calls == [(DUPLICATE_SLASH_PATTERN, 0)], (
            "duplicate-slash pattern must be compiled exactly once at import"
        )

        calls.clear()
        paths = [
            "/api//v1//channels//12345/messages",
            "/api/v1//users///123",
            "/api///v1//auth//login/",
        ]
        for _ in range(5):
            for path in paths:
                mw.extract_route_info(path, "GET")

        assert calls == [], (
            "per-request normalization must reuse the module-level pattern"
        )

        route, resource_id, webhook_id = mw.extract_route_info(
            "/api//v1//channels//12345/messages", "POST"
        )
        assert (route, resource_id, webhook_id) == (
            "POST /channels/{id}/messages",
            12345,
            None,
        )

        route, resource_id, webhook_id = mw.extract_route_info(
            "/api/v1//users///123", "GET"
        )
        assert (route, resource_id, webhook_id) == ("GET /users/{id}", 123, None)

        route, _, _ = mw.extract_route_info("/api///v1//auth//login/", "POST")
        assert route == "POST /auth/login"

        route, _, _ = mw.extract_route_info("/api//v1//feedback?x=1", "POST")
        assert route == "POST /feedback"
    finally:
        monkeypatch.undo()
