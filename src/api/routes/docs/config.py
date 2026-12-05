"""
Documentation configuration dataclasses.

This module contains all configuration dataclasses for the documentation system.
"""

import re
import time
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, List, Optional
from fastapi import Request

import utils.logger as logger
from src.core.security.hardening import (
    HardeningViolation,
    require_http_url,
    require_ws_url,
)


@dataclass
class ThemeConfig:
    """Theme configuration for documentation."""

    style: str = "dark"
    background_color: str = "#0d1117"
    surface_color: str = "#161b22"
    text_color: str = "#e6edf3"
    text_muted: str = "#8b949e"
    accent_color: str = "#58a6ff"
    accent_hover: str = "#79c0ff"
    border_color: str = "#21262d"
    border_light: str = "#30363d"
    font_family: str = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"
    code_font: str = "'JetBrains Mono', 'Fira Code', 'Cascadia Code', Consolas, 'Courier New', monospace"
    font_size_base: str = "15px"
    line_height: str = "1.7"
    border_radius_small: str = "4px"
    border_radius_medium: str = "6px"
    border_radius_large: str = "8px"
    transition_speed: str = "0.15s"
    sidebar_width: str = "260px"
    content_max_width: str = "860px"
    spacing_xs: str = "4px"
    spacing_sm: str = "8px"
    spacing_md: str = "16px"
    spacing_lg: str = "24px"
    spacing_xl: str = "32px"
    spacing_2xl: str = "48px"


@dataclass
class RateLimitConfig:
    """Rate limit configuration for docs."""

    enabled: bool = True
    requests: int = 60
    window_seconds: float = 60.0
    burst: int = 10
    per_ip: bool = True
    whitelist: List[str] = field(default_factory=list)


@dataclass
class CacheConfig:
    """Cache configuration."""

    enabled: bool = True
    ttl_seconds: int = 300
    cache_markdown: bool = True
    cache_html: bool = True
    max_entries: int = 100


@dataclass
class LoggingConfig:
    """Logging configuration."""

    enabled: bool = True
    level: str = "INFO"
    log_requests: bool = True
    log_errors: bool = True
    log_cache_hits: bool = False
    log_client_ip: bool = True


@dataclass
class SecurityConfig:
    """Security configuration."""

    allowed_extensions: List[str] = field(default_factory=lambda: [".md", ".json"])
    block_traversal: bool = True
    require_auth: bool = False


@dataclass
class NavItem:
    """Navigation item."""

    label: str
    path: str
    children: List["NavItem"] = field(default_factory=list)


@dataclass
class NavigationConfig:
    """Navigation configuration."""

    show_nav: bool = True
    items: List[NavItem] = field(default_factory=list)


@dataclass
class FeaturesConfig:
    """Feature flags."""

    enable_raw_endpoint: bool = True
    enable_search: bool = False
    show_version: bool = True
    show_last_updated: bool = True
    syntax_highlighting: bool = True


@dataclass
class DocsConfig:
    """Complete documentation configuration."""

    enabled: bool = True
    path: str = "/docs/api"
    title: str = "Plexichat Documentation"
    description: str = "Runtime documentation for the Plexichat backend"
    base_url: str = "https://your-plexichat-host.example/api/v1"
    websocket_url: str = "wss://your-plexichat-host.example/gateway"
    theme: ThemeConfig = field(default_factory=ThemeConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    navigation: NavigationConfig = field(default_factory=NavigationConfig)
    features: FeaturesConfig = field(default_factory=FeaturesConfig)


def _load_docs_config() -> DocsConfig:
    """Load documentation configuration from config file."""
    try:
        import utils.config as config

        docs_conf = config.get("docs", {})
    except RuntimeError:
        docs_conf = {}

    # Theme
    theme_conf = docs_conf.get("theme", {})
    theme = ThemeConfig(
        style=theme_conf.get("style", "dark"),
        background_color=theme_conf.get("background_color", "#0d1117"),
        surface_color=theme_conf.get("surface_color", "#161b22"),
        text_color=theme_conf.get("text_color", "#e6edf3"),
        text_muted=theme_conf.get("text_muted", "#8b949e"),
        accent_color=theme_conf.get("accent_color", "#58a6ff"),
        accent_hover=theme_conf.get("accent_hover", "#79c0ff"),
        border_color=theme_conf.get("border_color", "#21262d"),
        border_light=theme_conf.get("border_light", "#30363d"),
        font_family=theme_conf.get(
            "font_family",
            "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif",
        ),
        code_font=theme_conf.get(
            "code_font",
            "'JetBrains Mono', 'Fira Code', 'Cascadia Code', Consolas, 'Courier New', monospace",
        ),
        font_size_base=theme_conf.get("font_size_base", "15px"),
        line_height=theme_conf.get("line_height", "1.7"),
        border_radius_small=theme_conf.get("border_radius_small", "4px"),
        border_radius_medium=theme_conf.get("border_radius_medium", "6px"),
        border_radius_large=theme_conf.get("border_radius_large", "8px"),
        transition_speed=theme_conf.get("transition_speed", "0.15s"),
        sidebar_width=theme_conf.get("sidebar_width", "260px"),
        content_max_width=theme_conf.get("content_max_width", "860px"),
        spacing_xs=theme_conf.get("spacing_xs", "4px"),
        spacing_sm=theme_conf.get("spacing_sm", "8px"),
        spacing_md=theme_conf.get("spacing_md", "16px"),
        spacing_lg=theme_conf.get("spacing_lg", "24px"),
        spacing_xl=theme_conf.get("spacing_xl", "32px"),
        spacing_2xl=theme_conf.get("spacing_2xl", "48px"),
    )

    # Rate limit
    rl_conf = docs_conf.get("rate_limit", {})
    rate_limit = RateLimitConfig(
        enabled=rl_conf.get("enabled", True),
        requests=rl_conf.get("requests", 60),
        window_seconds=rl_conf.get("window_seconds", 60.0),
        burst=rl_conf.get("burst", 10),
        per_ip=rl_conf.get("per_ip", True),
        whitelist=rl_conf.get("whitelist", []),
    )

    # Cache
    cache_conf = docs_conf.get("cache", {})
    cache = CacheConfig(
        enabled=cache_conf.get("enabled", True),
        ttl_seconds=cache_conf.get("ttl_seconds", 300),
        cache_markdown=cache_conf.get("cache_markdown", True),
        cache_html=cache_conf.get("cache_html", True),
        max_entries=cache_conf.get("max_entries", 100),
    )

    # Logging
    log_conf = docs_conf.get("logging", {})
    logging_config = LoggingConfig(
        enabled=log_conf.get("enabled", True),
        level=log_conf.get("level", "INFO"),
        log_requests=log_conf.get("log_requests", True),
        log_errors=log_conf.get("log_errors", True),
        log_cache_hits=log_conf.get("log_cache_hits", False),
        log_client_ip=log_conf.get("log_client_ip", True),
    )

    # Security
    sec_conf = docs_conf.get("security", {})
    security = SecurityConfig(
        allowed_extensions=sec_conf.get("allowed_extensions", [".md", ".json"]),
        block_traversal=sec_conf.get("block_traversal", True),
        require_auth=sec_conf.get("require_auth", False),
    )

    return DocsConfig(
        enabled=docs_conf.get("enabled", True),
        path=docs_conf.get("path", "/docs/api"),
        title=docs_conf.get("title", "Plexichat Documentation"),
        description=docs_conf.get(
            "description", "Runtime documentation for the Plexichat backend"
        ),
        base_url=_configured_docs_url(
            docs_conf.get("base_url"),
            "Docs base URL",
            require_http_url,
            _DEFAULT_BASE_URL,
        ),
        websocket_url=_configured_docs_url(
            docs_conf.get("websocket_url"),
            "Docs websocket URL",
            require_ws_url,
            _DEFAULT_WEBSOCKET_URL,
        ),
        theme=theme,
        rate_limit=rate_limit,
        cache=cache,
        logging=logging_config,
        security=security,
        features=FeaturesConfig(
            enable_raw_endpoint=docs_conf.get("features", {}).get(
                "enable_raw_endpoint", True
            ),
            enable_search=docs_conf.get("features", {}).get("enable_search", False),
            show_version=docs_conf.get("features", {}).get("show_version", True),
            show_last_updated=docs_conf.get("features", {}).get(
                "show_last_updated", True
            ),
            syntax_highlighting=docs_conf.get("features", {}).get(
                "syntax_highlighting", True
            ),
        ),
    )


# Cache the config but allow refresh
_config_cache: Optional[DocsConfig] = None
_config_cache_time: float = 0
_CONFIG_CACHE_TTL = 60  # Refresh config every 60 seconds

_DEFAULT_BASE_URL = "https://your-plexichat-host.example/api/v1"
_DEFAULT_WEBSOCKET_URL = "wss://your-plexichat-host.example/gateway"


def _configured_docs_url(raw, field, validator, default):
    """Run a configured docs URL through the shared URL shape gate.

    ``docs.base_url`` / ``docs.websocket_url`` are operator config, but both
    are interpolated into delivered HTML. Embedded credentials, control
    characters, a backslash authority or a non-http(s)/ws(s) scheme must not
    reach a response, so apply the same shared gate used for other configured
    outbound URLs and fail closed to the canonical placeholder on violation.
    """
    value = str(raw or "").strip()
    if not value:
        return default
    try:
        return validator(value, field)
    except HardeningViolation:
        logger.warning(f"Rejected {field}: invalid configured docs URL; using default")
        return default


def get_docs_config() -> DocsConfig:
    """Get documentation configuration with caching."""
    global _config_cache, _config_cache_time
    now = time.time()
    if _config_cache is None or (now - _config_cache_time) > _CONFIG_CACHE_TTL:
        _config_cache = _load_docs_config()
        _config_cache_time = now
    return _config_cache


def is_docs_enabled() -> bool:
    """Check if documentation server is enabled."""
    return get_docs_config().enabled


# The Host header is client-controlled and is reflected into docs HTML as the
# runtime REST/gateway URLs (footer pills and {{BASE_URL}}/{{WS_URL}} markdown
# placeholders; the markdown renderer deliberately allows raw HTML). Restrict
# it to the characters a real hostname / host:port can contain. Quotes, angle
# brackets, whitespace, path separators, CRLF and other injection payloads are
# replaced by a neutral fallback before the value ever reaches a template.
#
# DEV/SECURITY note: an allowlist alone is not enough -- a well-formed hostile
# host such as ``attacker.example`` still passes it. Delivered URLs are pinned
# to the configured canonical origin in ``_runtime_docs_config``; the sanitizer
# is retained here for the host-derived path preserved from FIX.
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._\-:\[\]]+$")
_MAX_HOST_CHARS = 255
_FALLBACK_HOST = "localhost"


def _safe_request_host(request: Optional[Request]) -> str:
    """Return a Host header value that is safe to embed into generated HTML."""
    if request is None:
        return _FALLBACK_HOST
    host = request.headers.get("host", "")
    if (
        not isinstance(host, str)
        or not host
        or len(host) > _MAX_HOST_CHARS
        or not _SAFE_HOST_RE.fullmatch(host)
    ):
        return _FALLBACK_HOST
    return host


@lru_cache(maxsize=32)
def _cached_api_prefix(raw_prefix: Any) -> Any:
    """Resolve the request-invariant API prefix once per configured value.

    ``api_prefix`` is operator config: identical for every docs request. The
    previous code called ``get_api_config()`` on every request, which
    deep-copies the entire APIConfig (CORS lists and all) just to read this
    one string. ``get_api_config`` applies no transformation to the raw
    ``api_prefix`` value, so memoising by that raw value removes the repeated
    whole-config copy. A content key keeps reloads observable -- a changed
    value resolves fresh -- with identical output and no staleness.
    """
    return raw_prefix


def _docs_api_prefix() -> Any:
    """Return the configured docs API prefix without a whole-config copy."""
    try:
        import utils.config as config_util

        raw_prefix = config_util.get("api", {}).get("api_prefix", "/api/v1")
    except Exception:
        return "/api/v1"
    try:
        return _cached_api_prefix(raw_prefix)
    except TypeError:
        # An unhashable configured value cannot be a cache key; return it
        # verbatim, exactly as the previous get_api_config() read did.
        return raw_prefix


# SECURITY (DEV): the runtime REST/gateway URLs are interpolated into docs HTML
# (footer pills and the {{BASE_URL}}/{{WS_URL}} markdown placeholders, which
# mistune renders with escape=False) and into the docs HTML cache key. A
# caller-controlled Host/Origin must never select their authority: an earlier
# character allowlist stopped HTML injection but still accepted a well-formed
# hostile host such as ``attacker.example``, poisoning the delivered links and
# minting an unbounded per-host cache entry. Pin both URLs to the configured
# canonical origin and ignore request-supplied host/scheme entirely.
#
# PERFORMANCE (FIX): the API prefix is operator config and is now resolved via
# the memoized ``_docs_api_prefix`` helper instead of deep-copying the whole
# APIConfig on every request. That helper, the sanitized-host derivation and
# their call sites are all retained below; the derived URLs are deliberately
# discarded in favor of the pinned configured origin.
def _runtime_docs_config(request: Optional[Request], conf: DocsConfig) -> DocsConfig:
    """Return docs config with URLs pinned to the configured canonical origin.

    ``request`` is retained for call-site compatibility. FIX's memoized API
    prefix lookup and sanitized host/scheme derivation remain on this path,
    but no request-supplied value is allowed to select the authority of a
    delivered link or of a docs HTML cache entry.
    """
    api_prefix = _docs_api_prefix()

    # The derived values below exist only to preserve the legacy call shape;
    # they are discarded in favour of the configured canonical origin. An
    # internal render has no request, so there is nothing to derive.
    if request is None:
        del api_prefix
        return conf

    host = _safe_request_host(request)
    scheme = request.url.scheme or "http"
    if scheme not in ("http", "https"):
        scheme = "http"
    ws_scheme = "wss" if scheme == "https" else "ws"

    runtime_conf = replace(
        conf,
        base_url=f"{scheme}://{host}{api_prefix}",
        websocket_url=f"{ws_scheme}://{host}/gateway",
    )

    # Security fix wins: pin both URLs to the configured canonical origin.
    # ``runtime_conf`` is intentionally discarded -- Host/Origin are
    # attacker-controlled and have no authority over delivered destinations.
    del request, api_prefix, host, scheme, ws_scheme, runtime_conf
    return conf
