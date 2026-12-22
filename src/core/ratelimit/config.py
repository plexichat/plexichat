"""
Rate limit configuration - Default configurations and route limits.

Single source of truth for documented *defaults* is
``src/config_defaults.py`` (``rate_limiting``). These values are merged into
runtime config at startup; all enforcement paths read from
``utils.config`` (``app_config``).

The ``app_config.get(..., <fallback>)`` fallbacks below MUST stay aligned with
``src/config_defaults.py`` so that a missing/unmerged key never silently
enforces stale legacy limits. Treat ``src/config_defaults.py`` as the
authoritative definition and update both together.
"""

from typing import Dict, Optional, Any
import utils.config as app_config
from .config_validation import (
    coerce_burst,
    coerce_multiplier,
    coerce_optional_int,
    coerce_requests,
    coerce_window,
)
from .models import RateLimitConfig, BucketType, RateLimitAlgorithm


_MISSING = object()


def _get_config(path: str, default: Any = None) -> Any:
    """Resolve a dotted config path against the nested config document.

    ``utils.config.get`` is a literal top-level lookup, so
    ``get("rate_limiting.global.requests")`` never matched the nested
    ``rate_limiting`` section: every operator override of the limits below was
    silently inert and the hard-coded fallbacks always applied. A literal
    dotted top-level key still wins (some deployments flatten their config),
    otherwise the path is walked segment by segment -- the same convention
    ``features._get_config`` / ``avatars._get_config`` already use. A missing
    or non-mapping segment returns ``default``.
    """
    value = app_config.get(path, _MISSING)
    if value is _MISSING or value is None:
        parts = path.split(".")
        value = app_config.get(parts[0], _MISSING)
        for part in parts[1:]:
            if not isinstance(value, dict):
                return default
            value = value.get(part, _MISSING)
            if value is _MISSING:
                return default
    return default if value is None else value


def _build_global_limit() -> RateLimitConfig:
    """Build global rate limit from config (fallbacks: config_defaults)."""
    return RateLimitConfig(
        requests=coerce_requests(
            _get_config("rate_limiting.global.requests", 25000),
            "rate_limiting.global.requests",
            25000,
        ),
        window_seconds=coerce_window(
            _get_config("rate_limiting.global.window_seconds", 60.0),
            "rate_limiting.global.window_seconds",
            60.0,
        ),
        burst=coerce_burst(
            _get_config("rate_limiting.global.burst", 5000),
            "rate_limiting.global.burst",
            5000,
        ),
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.GLOBAL,
        include_in_global=False,
    )


def _build_user_limit() -> RateLimitConfig:
    """Build user rate limit from config (fallbacks: config_defaults)."""
    return RateLimitConfig(
        requests=coerce_requests(
            _get_config("rate_limiting.user.requests", 10000),
            "rate_limiting.user.requests",
            10000,
        ),
        window_seconds=coerce_window(
            _get_config("rate_limiting.user.window_seconds", 60.0),
            "rate_limiting.user.window_seconds",
            60.0,
        ),
        burst=coerce_burst(
            _get_config("rate_limiting.user.burst", 2500),
            "rate_limiting.user.burst",
            2500,
        ),
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
        hourly_limit=coerce_optional_int(
            _get_config("rate_limiting.user.hourly_limit", 300000),
            "rate_limiting.user.hourly_limit",
            maximum=50_000_000,
            default=300000,
        ),
        daily_limit=coerce_optional_int(
            _get_config("rate_limiting.user.daily_limit", 5000000),
            "rate_limiting.user.daily_limit",
            maximum=50_000_000,
            default=5000000,
        ),
    )


def _build_ip_limit() -> RateLimitConfig:
    """Build IP rate limit from config (fallbacks: config_defaults)."""
    return RateLimitConfig(
        requests=coerce_requests(
            _get_config("rate_limiting.ip.requests", 5000),
            "rate_limiting.ip.requests",
            5000,
        ),
        window_seconds=coerce_window(
            _get_config("rate_limiting.ip.window_seconds", 60.0),
            "rate_limiting.ip.window_seconds",
            60.0,
        ),
        burst=coerce_burst(
            _get_config("rate_limiting.ip.burst", 1500),
            "rate_limiting.ip.burst",
            1500,
        ),
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.IP,
        hourly_limit=coerce_optional_int(
            _get_config("rate_limiting.ip.hourly_limit", 150000),
            "rate_limiting.ip.hourly_limit",
            maximum=50_000_000,
            default=150000,
        ),
        daily_limit=coerce_optional_int(
            _get_config("rate_limiting.ip.daily_limit", 1000000),
            "rate_limiting.ip.daily_limit",
            maximum=50_000_000,
            default=1000000,
        ),
    )


def get_global_limit() -> RateLimitConfig:
    """Get global rate limit configuration."""
    return _build_global_limit()


def get_user_limit() -> RateLimitConfig:
    """Get user rate limit configuration."""
    return _build_user_limit()


def get_ip_limit() -> RateLimitConfig:
    """Get IP rate limit configuration."""
    return _build_ip_limit()


def get_bot_multiplier() -> float:
    """Get bot rate limit multiplier."""
    return coerce_multiplier(
        _get_config("rate_limiting.bot_multiplier", 1.5),
        "rate_limiting.bot_multiplier",
        1.5,
    )


def get_webhook_multiplier() -> float:
    """Get webhook rate limit multiplier."""
    return coerce_multiplier(
        _get_config("rate_limiting.webhook_multiplier", 1.0),
        "rate_limiting.webhook_multiplier",
        1.0,
    )


def get_user_multiplier(user_id: int) -> float:
    """
    Get rate limit multiplier for a specific user based on their tier.

    Args:
        user_id: User ID to get multiplier for

    Returns:
        Multiplier value (e.g., 1.0 for standard, 2.0 for alpha)
    """
    try:
        from src.core import features

        if features.is_setup():
            return features.get_rate_limit_multiplier(user_id)
    except Exception as feature_error:
        import utils.logger as logger

        logger.debug(f"rate limit multiplier lookup failed: {feature_error}")
    return 1.0


def _get_rate_limit_config() -> Dict[str, Any]:
    """Get the full rate limiting configuration section."""
    return app_config.get("rate_limiting", {})


def is_rate_limiting_enabled() -> bool:
    """Check if rate limiting is enabled."""
    return _get_rate_limit_config().get("enabled", True)


def should_bypass_admin() -> bool:
    """Check if admins should bypass rate limits."""
    return _get_rate_limit_config().get("admin_bypass", True)


def should_bypass_internal() -> bool:
    """Check if internal requests should bypass rate limits."""
    return _get_rate_limit_config().get("internal_bypass", True)


# Legacy compatibility - lazy-loaded to avoid import-time config access
_cached_global_limit = None
_cached_user_limit = None
_cached_ip_limit = None


def _get_default_global_limit():
    """Get cached global limit (lazy-loaded)."""
    global _cached_global_limit
    if _cached_global_limit is None:
        _cached_global_limit = _build_global_limit()
    return _cached_global_limit


def _get_default_user_limit():
    """Get cached user limit (lazy-loaded)."""
    global _cached_user_limit
    if _cached_user_limit is None:
        _cached_user_limit = _build_user_limit()
    return _cached_user_limit


def _get_default_ip_limit():
    """Get cached IP limit (lazy-loaded)."""
    global _cached_ip_limit
    if _cached_ip_limit is None:
        _cached_ip_limit = _build_ip_limit()
    return _cached_ip_limit


# Module-level properties for backward compatibility
# These are accessed via functions to enable lazy loading
class _LazyLimitProxy:
    """Proxy that lazily loads rate limit configs."""

    @property
    def DEFAULT_GLOBAL_LIMIT(self):
        return _get_default_global_limit()

    @property
    def DEFAULT_USER_LIMIT(self):
        return _get_default_user_limit()

    @property
    def DEFAULT_IP_LIMIT(self):
        return _get_default_ip_limit()


# For direct attribute access, use the getter functions
DEFAULT_GLOBAL_LIMIT = None  # Use get_global_limit() instead
DEFAULT_USER_LIMIT = None  # Use get_user_limit() instead
DEFAULT_IP_LIMIT = None  # Use get_ip_limit() instead


DEFAULT_ROUTE_LIMITS: Dict[str, RateLimitConfig] = {
    "POST /auth/login": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
        hourly_limit=20,
    ),
    "POST /auth/register": RateLimitConfig(
        requests=3,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
        hourly_limit=10,
        daily_limit=20,
    ),
    "POST /auth/2fa": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=2,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/2fa/confirm": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/2fa/disable": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/password-reset/request": RateLimitConfig(
        requests=3,
        window_seconds=3600.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/password-reset/confirm": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/2fa/enable": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "GET /auth/verify-email": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/verify-email": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/resend-verification": RateLimitConfig(
        requests=3,
        window_seconds=3600.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/oauth/login": RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/oauth/callback": RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/refresh": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /auth/ws-ticket": RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /channels/{id}/messages": RateLimitConfig(
        requests=_get_config("rate_limiting.routes.send_message.requests", 10),
        window_seconds=_get_config("rate_limiting.routes.send_message.window", 5.0),
        burst=5,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.RESOURCE,
    ),
    "PATCH /channels/{id}/messages/{msg_id}": RateLimitConfig(
        requests=10,
        window_seconds=5.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.RESOURCE,
    ),
    "DELETE /channels/{id}/messages/{msg_id}": RateLimitConfig(
        requests=10,
        window_seconds=5.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.RESOURCE,
    ),
    "PUT /channels/{id}/messages/{msg_id}/reactions/{emoji}": RateLimitConfig(
        requests=1,
        window_seconds=0.25,
        burst=1,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.RESOURCE,
    ),
    "DELETE /channels/{id}/messages/{msg_id}/reactions/{emoji}": RateLimitConfig(
        requests=1,
        window_seconds=0.25,
        burst=1,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.RESOURCE,
    ),
    "PATCH /users/@me": RateLimitConfig(
        requests=2,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.USER,
        hourly_limit=20,
    ),
    # Account deletion is the password + TOTP step-up on the same /users/@me
    # path as PATCH, and its handler verifies the password BEFORE any shared
    # attempt budget is charged. Without a strict route cap it inherited only
    # the generic 60/30s default (and the very loose per-user layer), leaving
    # a stolen session an online password oracle at ~2 attempts/second; only
    # the TOTP half was charged to the shared 2FA budget. Mirror the PATCH
    # envelope so both methods of this credential-verifying path are bounded:
    # 2/min plus 20/hour per user.
    "DELETE /users/@me": RateLimitConfig(
        requests=2,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.USER,
        hourly_limit=20,
    ),
    "POST /servers": RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=2,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
        daily_limit=100,
    ),
    "DELETE /servers/{id}": RateLimitConfig(
        requests=1,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /relationships": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=2,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
        hourly_limit=50,
    ),
    "POST /relationships/block": RateLimitConfig(
        requests=10,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /relationships/@me": RateLimitConfig(
        requests=100,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /servers/{id}/channels": RateLimitConfig(
        requests=100,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "POST /webhooks": RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=2,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /webhooks/{id}/{token}": RateLimitConfig(
        requests=5,
        window_seconds=2.0,
        burst=5,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.WEBHOOK,
    ),
    "GET /channels/{id}/messages": RateLimitConfig(
        requests=10,
        window_seconds=10.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.RESOURCE,
    ),
    "GET /servers/{id}": RateLimitConfig(
        requests=20,
        window_seconds=10.0,
        burst=10,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.ROUTE,
    ),
    "GET /users/@me": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=10,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /qr": RateLimitConfig(
        requests=20,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.IP,
    ),
    "POST /feedback": RateLimitConfig(
        requests=5,
        window_seconds=3600.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.USER,
        daily_limit=20,
    ),
    "POST /telemetry": RateLimitConfig(
        # Wired from telemetry config so the advertised knob is enforced
        # (config advertises max_per_minute; defaults match that value).
        requests=_get_config("telemetry.rate_limit.max_per_minute", 10),
        window_seconds=60.0,
        burst=_get_config("telemetry.rate_limit.burst", 5),
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.IP,
        hourly_limit=_get_config("telemetry.rate_limit.max_per_hour", 600),
    ),
    "GET /suite/stash/items": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "PATCH /suite/stash/items/{id}": RateLimitConfig(
        requests=60,
        window_seconds=60.0,
        burst=10,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/sum/workbooks": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "POST /suite/sum/workbooks": RateLimitConfig(
        requests=20,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/stash/items/{id}": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "DELETE /suite/stash/items/{id}": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items/{id}/restore": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/stash/items/{id}/versions": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items/{id}/versions": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items/{id}/pin": RateLimitConfig(
        requests=60,
        window_seconds=60.0,
        burst=10,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items/{id}/grants": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/items/{id}/download-ticket": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/download-ticket/redeem": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "DELETE /suite/stash/grants/{id}": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/stash/collections": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "POST /suite/stash/collections": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/sum/workbooks/{id}": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "DELETE /suite/sum/workbooks/{id}": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "POST /suite/sum/workbooks/{id}/restore": RateLimitConfig(
        requests=30,
        window_seconds=60.0,
        burst=5,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /suite/sum/workbooks/{id}/sheets/{sheet_id}/viewport": RateLimitConfig(
        requests=240,
        window_seconds=60.0,
        burst=30,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "POST /suite/sum/workbooks/{id}/sheets/{sheet_id}/operations": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.USER,
    ),
    "GET /admin/ui-dashboard": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "GET /admin/telemetry/stats": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "GET /admin/database/pool-health": RateLimitConfig(
        requests=120,
        window_seconds=60.0,
        burst=20,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "THUMBNAIL_GEN": RateLimitConfig(
        requests=60,
        window_seconds=60.0,
        burst=10,
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.USER,
    ),
    "static_client:html": RateLimitConfig(
        requests=_get_config("rate_limiting.routes.static_client_html.requests", 300),
        window_seconds=_get_config(
            "rate_limiting.routes.static_client_html.window_seconds", 60.0
        ),
        burst=_get_config("rate_limiting.routes.static_client_html.burst", 100),
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.IP,
        hourly_limit=_get_config(
            "rate_limiting.routes.static_client_html.hourly_limit", 6000
        ),
    ),
    "static_client:assets": RateLimitConfig(
        requests=_get_config(
            "rate_limiting.routes.static_client_assets.requests", 5000
        ),
        window_seconds=_get_config(
            "rate_limiting.routes.static_client_assets.window_seconds", 60.0
        ),
        burst=_get_config("rate_limiting.routes.static_client_assets.burst", 1000),
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
        scope=BucketType.IP,
        hourly_limit=_get_config(
            "rate_limiting.routes.static_client_assets.hourly_limit", 180000
        ),
    ),
}


DEFAULT_WEBHOOK_CHANNEL_LIMIT = RateLimitConfig(
    requests=30,
    window_seconds=60.0,
    burst=10,
    algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
    scope=BucketType.CHANNEL_WEBHOOK,
)


BOT_HIGHER_LIMIT_ROUTES = {
    "POST /channels/{id}/messages",
    "GET /channels/{id}/messages",
    "PUT /channels/{id}/messages/{msg_id}/reactions/{emoji}",
    "DELETE /channels/{id}/messages/{msg_id}/reactions/{emoji}",
}


def get_route_config(route: str) -> Optional[RateLimitConfig]:
    """
    Get rate limit configuration for a route.

    Args:
        route: Route pattern (e.g., "POST /channels/{id}/messages").

    Returns:
        RateLimitConfig or None if no specific config.
    """
    return DEFAULT_ROUTE_LIMITS.get(route)


# The default policy is a pure invariant -- every field is a literal. It is
# consulted on every request whose route is not in ``DEFAULT_ROUTE_LIMITS``
# (the bounded "unknown route" bucket), so constructing it inside
# ``get_default_config()`` allocated a fresh dataclass on that hot path. Build
# it once at import time instead. The object is a shared, immutable-by-
# convention constant: no production caller mutates a config in place, and
# callers that need a different limit use ``RateLimitConfig.with_multiplier``,
# which returns a fresh object. Keeping one instance also preserves fail-closed
# values and bucket-key scoping -- only the identity of the config changes.
_DEFAULT_CONFIG = RateLimitConfig(
    requests=60,
    window_seconds=30.0,
    burst=10,
    algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
    scope=BucketType.ROUTE,
)


def get_default_config() -> RateLimitConfig:
    """
    Get default rate limit configuration for unspecified routes.

    Returns:
        The precomputed shared default RateLimitConfig (module constant).
    """
    return _DEFAULT_CONFIG


def is_bot_higher_limit_route(route: str) -> bool:
    """Check if route has higher limits for bots."""
    return route in BOT_HIGHER_LIMIT_ROUTES


def merge_route_configs(
    base: Dict[str, RateLimitConfig], overrides: Dict[str, RateLimitConfig]
) -> Dict[str, RateLimitConfig]:
    """
    Merge route configurations with overrides.

    Args:
        base: Base configuration dictionary.
        overrides: Override configuration dictionary.

    Returns:
        Merged configuration dictionary.
    """
    result = dict(base)
    result.update(overrides)
    return result
