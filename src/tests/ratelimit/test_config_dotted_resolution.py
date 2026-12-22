"""Dotted rate-limit config paths must resolve against the nested document.

``utils.config.get`` is a literal top-level lookup, so every
``rate_limiting.<section>.<key>`` override read by
``src/core/ratelimit/config.py`` silently missed the nested section and the
hard-coded fallbacks always applied. These tests pin the alias resolution
(a literal dotted top-level key still wins, otherwise the path is walked
segment by segment) and that the effective limit builders follow operator
overrides instead of the fallbacks.
"""

from typing import Any, Dict

import pytest

import src.core.ratelimit.config as rl_config
import utils.config as app_config
from src.core.ratelimit.config import DEFAULT_ROUTE_LIMITS
from src.core.ratelimit.middleware import COMMON_ROUTES, ROUTE_PATTERNS


def _fake_document(monkeypatch: pytest.MonkeyPatch, document: Dict[str, Any]) -> None:
    """Replace the config lookup with an in-memory nested document."""

    def fake_get(key: str, default: Any = None) -> Any:
        return document.get(key, default)

    monkeypatch.setattr(rl_config.app_config, "get", fake_get)


class TestDottedAliasResolution:
    """``_get_config`` resolves nested paths without breaking literal keys."""

    def test_nested_path_resolves(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_document(monkeypatch, {"a": {"b": {"c": 7}}})
        assert rl_config._get_config("a.b.c", 0) == 7

    def test_literal_dotted_key_wins(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A deployment that flattens its config still gets its exact value.
        _fake_document(monkeypatch, {"a.b": 3, "a": {"b": 7}})
        assert rl_config._get_config("a.b", 0) == 3

    def test_missing_path_returns_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_document(monkeypatch, {"a": {"b": 1}})
        assert rl_config._get_config("a.c", 99) == 99
        assert rl_config._get_config("x.y", 99) == 99

    def test_non_mapping_segment_returns_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_document(monkeypatch, {"a": 5})
        assert rl_config._get_config("a.b", 99) == 99

    def test_none_value_falls_back(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_document(monkeypatch, {"a": {"b": None}})
        assert rl_config._get_config("a.b", 42) == 42


class TestEffectiveLimitsFollowConfig:
    """The limit builders read the nested runtime config, not the fallbacks."""

    def test_global_limit(self) -> None:
        expected = app_config.get("rate_limiting")["global"]
        limit = rl_config.get_global_limit()
        assert limit.requests == expected["requests"]
        assert limit.window_seconds == expected["window_seconds"]
        assert limit.burst == expected["burst"]

    def test_user_limit(self) -> None:
        expected = app_config.get("rate_limiting")["user"]
        limit = rl_config.get_user_limit()
        assert limit.requests == expected["requests"]
        assert limit.window_seconds == expected["window_seconds"]
        assert limit.burst == expected["burst"]
        assert limit.hourly_limit == expected["hourly_limit"]
        assert limit.daily_limit == expected["daily_limit"]

    def test_ip_limit(self) -> None:
        expected = app_config.get("rate_limiting")["ip"]
        limit = rl_config.get_ip_limit()
        assert limit.requests == expected["requests"]
        assert limit.hourly_limit == expected["hourly_limit"]
        assert limit.daily_limit == expected["daily_limit"]

    def test_route_override(self) -> None:
        expected = app_config.get("rate_limiting")["routes"]["send_message"]
        config = DEFAULT_ROUTE_LIMITS["POST /channels/{id}/messages"]
        assert config.requests == expected["requests"]
        assert config.window_seconds == expected["window"]

    def test_test_config_differs_from_fallbacks(self) -> None:
        # Non-vacuity guard: if the test config equalled the module fallbacks
        # the assertions above would pass even with the literal lookup bug.
        section = app_config.get("rate_limiting")
        assert section["global"]["requests"] != 25000
        assert section["user"]["requests"] != 10000


class TestConfiguredRoutesAreReachable:
    """A configured route the middleware can never emit is dead policy."""

    _HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}

    @pytest.mark.parametrize(
        "route",
        sorted(
            route
            for route in DEFAULT_ROUTE_LIMITS
            if route.split(" ", 1)[0] in {"GET", "POST", "PUT", "PATCH", "DELETE"}
        ),
    )
    def test_route_has_a_middleware_mapping(self, route: str) -> None:
        method = route.split(" ", 1)[0]
        emitted = any(
            value.replace("{method}", method) == route
            for value in COMMON_ROUTES.values()
        ) or any(
            template.replace("{method}", method) == route
            for _, template in ROUTE_PATTERNS
        )
        assert emitted, (
            f"{route!r} is configured but no middleware mapping can produce it; "
            "the entry is dead policy"
        )

    def test_media_upload_uses_the_live_chunked_routes(self) -> None:
        # Uploads are /media/upload/session|chunk|complete, not /media/upload.
        # The dead entry was removed from DEFAULT_ROUTE_LIMITS and from
        # COMMON_ROUTES; the media module enforces its own upload limits.
        assert "POST /media/upload" not in DEFAULT_ROUTE_LIMITS
        assert "/api/v1/media/upload" not in COMMON_ROUTES
