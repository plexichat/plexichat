"""
Typed configuration for the static client feature.

Values are loaded from the central ``config`` store (config.yaml) and
validated on read. Defaults live in :mod:`src.config_defaults`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import utils.config as _config

from src.core.security.hardening import (
    HardeningViolation,
    require_http_url,
)


@dataclass(frozen=True)
class GitLabConfig:
    """GitLab Releases API connection settings."""

    project_id: Optional[int] = None
    api_url: str = "https://gitlab.plexichat.com/api/v4"
    private_token_env: str = "PLEXICHAT_GITLAB_TOKEN"
    verify_tls: bool = True
    request_timeout_seconds: int = 30
    # Integrity gate for downloaded client code. A release without a matching
    # ``dist.zip.sha256`` asset must not be installed silently: the zip becomes
    # the web app served to every user, so an unverified download is a
    # supply-chain hole. Operators with legacy releases that genuinely lack a
    # checksum asset can opt out explicitly, but the secure default is to
    # refuse.
    require_sha256: bool = True

    def __post_init__(self) -> None:
        """Screen the configured GitLab API base URL through the shared gate.

        ``static_client.git_lab.api_url`` is operator config, but it is the base
        URL of the outbound HTTP client that performs the automatic update check
        and sends the ``PRIVATE-TOKEN`` header. Without the shared shape gate a
        value with embedded credentials, a backslash authority, control
        characters or a non-http(s) scheme reaches ``requests`` verbatim, where
        the parser and the HTTP client disagree about the host actually
        contacted. Fail closed when the config is read.
        """
        try:
            validated = require_http_url(self.api_url, "GitLab API URL")
        except HardeningViolation as exc:
            raise ValueError(f"Invalid GitLab API URL: {exc}") from exc
        if validated != self.api_url:
            object.__setattr__(self, "api_url", validated)

    def resolved_token(self) -> Optional[str]:
        """Return the configured private token from the environment, if any."""
        return os.environ.get(self.private_token_env) or None


@dataclass(frozen=True)
class CacheControlConfig:
    """Per-file-type Cache-Control header values."""

    hashed_assets: str = "public, max-age=31536000, immutable"
    html: str = "no-store, max-age=0"
    other: str = "public, max-age=300"


@dataclass(frozen=True)
class SecurityHeadersConfig:
    """Static response security headers (sent on every served response)."""

    x_content_type_options: str = "nosniff"
    x_frame_options: str = "SAMEORIGIN"
    referrer_policy: str = "strict-origin-when-cross-origin"
    permissions_policy: str = "geolocation=(), microphone=(self), camera=()"
    content_security_policy: str = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self' data:; "
        "img-src 'self' data: blob:; media-src 'self' blob: data:; "
        "worker-src blob:; connect-src 'self' wss:; "
        "manifest-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none';"
    )


@dataclass(frozen=True)
class StaticRateLimitTier:
    """Per-tier rate-limit settings for static responses."""

    requests: int = 300
    window_seconds: float = 60.0
    burst: int = 60


@dataclass(frozen=True)
class StaticRateLimitConfig:
    """Two-tier static response rate limiting (HTML vs hashed assets)."""

    enabled: bool = True
    html: StaticRateLimitTier = field(default_factory=StaticRateLimitTier)
    assets: StaticRateLimitTier = field(
        default_factory=lambda: StaticRateLimitTier(requests=1200, burst=120)
    )


@dataclass(frozen=True)
class ConfigInjectionConfig:
    """Runtime config.js injection settings."""

    enabled: bool = True
    filename: str = "config.js"
    public_server_url: str = ""
    content: str = (
        'window.PLEXICHAT_CONFIG = {{ serverUrl: "{origin}", '
        'hideServerField: true, defaultTheme: "ocean", '
        'version: "{version}" }};'
    )


@dataclass(frozen=True)
class StaticClientConfig:
    """Top-level static client configuration."""

    enabled: bool = False
    serve: bool = True
    install_dir: str = ""
    source: str = "gitlab_release"
    version_pin: str = "latest"
    auto_update: bool = True
    auto_update_min_age_seconds: int = 3600
    auto_update_check_interval_seconds: int = 3600
    git_lab: GitLabConfig = field(default_factory=GitLabConfig)
    cache_control: CacheControlConfig = field(default_factory=CacheControlConfig)
    security_headers: SecurityHeadersConfig = field(
        default_factory=SecurityHeadersConfig
    )
    rate_limit: StaticRateLimitConfig = field(default_factory=StaticRateLimitConfig)
    max_zip_size_bytes: int = 104857600
    spa_routes: Dict[str, str] = field(default_factory=dict)
    log_downloads: bool = False
    config_injection: ConfigInjectionConfig = field(
        default_factory=ConfigInjectionConfig
    )
    invite_redirect: bool = True

    def install_path(self) -> Path:
        """Absolute install directory path."""
        p = Path(self.install_dir).expanduser()
        if not p.is_absolute():
            p = (Path.home() / ".plexichat" / "client").resolve()
        return p

    def sorted_spa_routes(self) -> List[Tuple[str, str]]:
        """SPA routes ordered longest-prefix-first."""
        return sorted(self.spa_routes.items(), key=lambda kv: -len(kv[0]))


def _coerce_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _coerce_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in ("1", "true", "yes", "on")
    return default


def _coerce_str(value: Any, default: str) -> str:
    return value if isinstance(value, str) else default


# Referrer-Policy values that cannot disclose a URL's path/query (which on the
# SPA carry invite codes, password-reset tokens and session identifiers) to a
# cross-origin destination via the ``Referer`` header. This mirrors the API
# perimeter's canonical set in ``security_header_policy._REFERRER_SAFE``.
#
# The static-client middleware is installed OUTSIDE ``SecurityHeadersMiddleware``
# and short-circuits it for every handled path, so the API's fail-closed header
# stamper never touches an SPA response. This read is the ONLY boundary for the
# Referrer-Policy on token-bearing pages (``/app.html?invite=CODE``,
# ``/reset-password?token=...``), which load third-party fonts/images. Anything
# weaker (``unsafe-url``, ``no-referrer-when-downgrade``,
# ``origin-when-cross-origin``), empty, or comma-joined collapses to the strict
# canonical value so an operator typo cannot silently leak credentials.
_REFERRER_POLICY_DEFAULT = "strict-origin-when-cross-origin"
_RESTRICTIVE_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "origin",
        "same-origin",
        "strict-origin",
        _REFERRER_POLICY_DEFAULT,
    }
)


def _coerce_referrer_policy(value: Any, default: str = _REFERRER_POLICY_DEFAULT) -> str:
    if isinstance(value, str):
        candidate = value.strip().lower()
        if candidate in _RESTRICTIVE_REFERRER_POLICIES:
            return candidate
    return default


# The static-client middleware is outermost and short-circuits the API's
# fail-closed security-header stamper for every SPA path, including the client's
# authentication pages (login / registration / password reset).  Those are the
# documents an attacker wants to frame, so the directive emitted here is the
# ONLY effective X-Frame-Options boundary for them.  Only the two modern
# framing directives that every mainstream browser honours are accepted.
# ``ALLOW-FROM`` is obsolete (ignored by current Chromium/Firefox) and its
# origin grammar is parser-differential territory, and anything empty,
# comma-joined or arbitrary collapses to the canonical restrictive value so an
# operator typo cannot silently reopen clickjacking / login-CSRF on the auth UI.
_FRAME_OPTIONS_DEFAULT = "SAMEORIGIN"
_RESTRICTIVE_FRAME_OPTIONS = frozenset({"DENY", "SAMEORIGIN"})


def _coerce_frame_options(value: Any, default: str = _FRAME_OPTIONS_DEFAULT) -> str:
    if isinstance(value, str):
        candidate = value.strip().upper()
        if candidate in _RESTRICTIVE_FRAME_OPTIONS:
            return candidate
    return default


# The static-client middleware is outermost and short-circuits the API's
# fail-closed response-policy stamper for every SPA path, so the API perimeter's
# canonical CSP is never applied to an SPA response. This read is the ONLY CSP
# boundary for the token-bearing auth pages. Before the fix it used a plain
# ``_coerce_str``, so an operator typo or an over-permissive value
# (``default-src *``, ``script-src ... 'unsafe-inline' 'unsafe-eval'``,
# ``frame-ancestors *``) was stamped verbatim on every served document. Only
# policies that keep a restrictive baseline are accepted; anything else
# collapses to the canonical default so a misconfiguration cannot silently
# reopen XSS / framing on the client surface.
_CSP_RESTRICTIVE_DEFAULT_SOURCES = frozenset({"'self'", "'none'"})
_CSP_RESTRICTIVE_FRAME_ANCESTORS = frozenset({"'none'", "'self'"})
# ``object-src`` falls back to ``default-src``, and ``base-uri`` does not fall
# back at all: a policy without an explicit ``base-uri`` lets an injected
# ``<base>`` retarget every relative URL on the token-bearing auth pages. Both
# must be pinned by the policy itself, not inherited by accident.
_CSP_RESTRICTIVE_OBJECT_SOURCES = frozenset({"'none'"})
_CSP_RESTRICTIVE_BASE_URIS = frozenset({"'none'", "'self'"})
_CSP_SAFE_SCRIPT_SOURCES = frozenset({"'self'", "'none'", "'strict-dynamic'"})


def _parse_csp_directives(value: str) -> Dict[str, frozenset]:
    directives: Dict[str, frozenset] = {}
    for chunk in value.split(";"):
        tokens = chunk.strip().lower().split()
        if tokens:
            directives[tokens[0]] = frozenset(tokens[1:])
    return directives


def _is_script_source_safe(token: str) -> bool:
    return token in _CSP_SAFE_SCRIPT_SOURCES or token.startswith(
        ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
    )


def _is_fail_closed_csp(value: str) -> bool:
    directives = _parse_csp_directives(value)
    default_src = directives.get("default-src", frozenset())
    if not default_src or not default_src <= _CSP_RESTRICTIVE_DEFAULT_SOURCES:
        return False
    script_src = directives.get("script-src", default_src)
    if not script_src or not all(_is_script_source_safe(t) for t in script_src):
        return False
    frame_ancestors = directives.get("frame-ancestors")
    if frame_ancestors is not None and not (
        frame_ancestors <= _CSP_RESTRICTIVE_FRAME_ANCESTORS
    ):
        return False
    object_src = directives.get("object-src")
    if object_src is None or not object_src <= _CSP_RESTRICTIVE_OBJECT_SOURCES:
        return False
    base_uri = directives.get("base-uri")
    if base_uri is None or not base_uri <= _CSP_RESTRICTIVE_BASE_URIS:
        return False
    return True


def _coerce_content_security_policy(value: Any, default: Optional[str] = None) -> str:
    if default is None:
        default = SecurityHeadersConfig().content_security_policy
    if isinstance(value, str) and _is_fail_closed_csp(value):
        return value
    return default


# ``permissions_policy`` is read by the outermost static-client middleware and
# stamped on every SPA document, including the auth pages; the API perimeter's
# canonical Permissions-Policy never reaches those responses. Before the fix it
# used a plain ``_coerce_str``, so an operator value granting a capability to
# ``*`` (``geolocation=*, camera=*``) was served verbatim. Only policies whose
# every allowlist stays restrictive are accepted; anything else collapses to
# the canonical default.


def _parse_permissions_policy(value: str) -> Optional[List[Tuple[str, frozenset]]]:
    """Split a Permissions-Policy into ``(feature, allowlist_tokens)`` pairs.

    Directives are comma-separated, but allowlists may themselves contain
    commas (multiple origins), so separators are only recognised outside
    parentheses. ``None`` means the grammar is malformed and the caller must
    fail closed.
    """
    parts: List[str] = []
    buffer: List[str] = []
    depth = 0
    for char in value:
        if char == "(":
            depth += 1
            buffer.append(char)
        elif char == ")":
            depth = max(depth - 1, 0)
            buffer.append(char)
        elif char in ",;" and depth == 0:
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))

    parsed: List[Tuple[str, frozenset]] = []
    for part in parts:
        chunk = part.strip()
        if not chunk:
            continue
        name, separator, allowlist = chunk.partition("=")
        name = name.strip().lower()
        if not separator or not name or not name.replace("-", "").isalnum():
            return None
        allowlist = allowlist.strip()
        if allowlist.startswith("(") and allowlist.endswith(")"):
            allowlist = allowlist[1:-1]
        elif "(" in allowlist or ")" in allowlist:
            return None
        tokens = frozenset(
            token.strip().strip("\"'").lower()
            for token in allowlist.replace(",", " ").split()
        )
        parsed.append((name, tokens))
    return parsed or None


def _is_fail_closed_permissions_policy(value: str) -> bool:
    directives = _parse_permissions_policy(value)
    if directives is None:
        return False
    # Inspect every directive instance, not just the last one for a feature:
    # browsers disagree on duplicate handling, so a conflicting ``*`` anywhere
    # is treated as a downgrade. An origin token can never legitimately contain
    # ``*``, so any such token is likewise rejected.
    return not any("*" in token for _feature, tokens in directives for token in tokens)


def _coerce_permissions_policy(value: Any, default: Optional[str] = None) -> str:
    if default is None:
        default = SecurityHeadersConfig().permissions_policy
    if isinstance(value, str) and _is_fail_closed_permissions_policy(value):
        return value
    return default


def get_static_client_config() -> StaticClientConfig:
    """Load :class:`StaticClientConfig` from the central config store.

    Missing keys fall back to defaults; unknown keys are ignored.
    """
    try:
        raw = _config.get("static_client", {}) or {}
    except RuntimeError:
        raw = {}

    if not isinstance(raw, dict):
        raw = {}

    home_dir = Path.home() / ".plexichat"
    default_install = str(home_dir / "client")

    git_raw = raw.get("git_lab", {}) if isinstance(raw.get("git_lab"), dict) else {}
    project_id = _coerce_int(git_raw.get("project_id"), 0)
    project_id_opt: Optional[int] = project_id if project_id > 0 else None

    cache_raw = raw.get("cache_control", {}) or {}
    sec_raw = raw.get("security_headers", {}) or {}
    rl_raw = raw.get("rate_limit", {}) or {}
    cfg_raw = raw.get("config_injection", {}) or {}

    html_rl = rl_raw.get("html", {}) if isinstance(rl_raw.get("html"), dict) else {}
    assets_rl = (
        rl_raw.get("assets", {}) if isinstance(rl_raw.get("assets"), dict) else {}
    )

    spa_raw = raw.get("spa_routes", {}) or {}
    spa_routes: Dict[str, str] = {}
    if isinstance(spa_raw, dict):
        for k, v in spa_raw.items():
            if isinstance(k, str) and isinstance(v, str):
                prefix = k if k.startswith("/") else f"/{k}"
                spa_routes[prefix] = v

    # Env-var override for the public server URL injected into config.js.
    # PLEXICHAT_PUBLIC_SERVER_URL=http://chat.example.com  -> use that
    # PLEXICHAT_PUBLIC_SERVER_URL= (empty)                -> fall back to
    #                                                        the default
    env_public = os.environ.get("PLEXICHAT_PUBLIC_SERVER_URL")

    return StaticClientConfig(
        enabled=_coerce_bool(raw.get("enabled"), False),
        serve=_coerce_bool(raw.get("serve"), True),
        install_dir=_coerce_str(raw.get("install_dir"), default_install),
        source=_coerce_str(raw.get("source"), "gitlab_release"),
        version_pin=_coerce_str(raw.get("version_pin"), "latest"),
        auto_update=_coerce_bool(raw.get("auto_update"), True),
        auto_update_min_age_seconds=_coerce_int(
            raw.get("auto_update_min_age_seconds"), 3600
        ),
        auto_update_check_interval_seconds=_coerce_int(
            raw.get("auto_update_check_interval_seconds"), 3600
        ),
        git_lab=GitLabConfig(
            project_id=project_id_opt,
            api_url=_coerce_str(
                git_raw.get("api_url"), "https://gitlab.plexichat.com/api/v4"
            ),
            private_token_env=_coerce_str(
                git_raw.get("private_token_env"), "PLEXICHAT_GITLAB_TOKEN"
            ),
            verify_tls=_coerce_bool(git_raw.get("verify_tls"), True),
            request_timeout_seconds=_coerce_int(
                git_raw.get("request_timeout_seconds"), 30
            ),
            require_sha256=_coerce_bool(git_raw.get("require_sha256"), True),
        ),
        cache_control=CacheControlConfig(
            hashed_assets=_coerce_str(
                cache_raw.get("hashed_assets"),
                "public, max-age=31536000, immutable",
            ),
            html=_coerce_str(cache_raw.get("html"), "no-store, max-age=0"),
            other=_coerce_str(cache_raw.get("other"), "public, max-age=300"),
        ),
        security_headers=SecurityHeadersConfig(
            x_content_type_options=_coerce_str(
                sec_raw.get("x_content_type_options"), "nosniff"
            ),
            x_frame_options=_coerce_frame_options(sec_raw.get("x_frame_options")),
            referrer_policy=_coerce_referrer_policy(sec_raw.get("referrer_policy")),
            permissions_policy=_coerce_permissions_policy(
                sec_raw.get("permissions_policy")
            ),
            content_security_policy=_coerce_content_security_policy(
                sec_raw.get("content_security_policy")
            ),
        ),
        rate_limit=StaticRateLimitConfig(
            enabled=_coerce_bool(rl_raw.get("enabled"), True),
            html=StaticRateLimitTier(
                requests=_coerce_int(html_rl.get("requests"), 300),
                window_seconds=float(html_rl.get("window_seconds", 60.0)),
                burst=_coerce_int(html_rl.get("burst"), 60),
            ),
            assets=StaticRateLimitTier(
                requests=_coerce_int(assets_rl.get("requests"), 1200),
                window_seconds=float(assets_rl.get("window_seconds", 60.0)),
                burst=_coerce_int(assets_rl.get("burst"), 120),
            ),
        ),
        max_zip_size_bytes=_coerce_int(raw.get("max_zip_size_bytes"), 104857600),
        spa_routes=spa_routes,
        log_downloads=_coerce_bool(raw.get("log_downloads"), False),
        config_injection=ConfigInjectionConfig(
            enabled=_coerce_bool(cfg_raw.get("enabled"), True),
            filename=_coerce_str(cfg_raw.get("filename"), "config.js"),
            public_server_url=_coerce_str(
                env_public
                if env_public is not None
                else cfg_raw.get("public_server_url"),
                "",
            ),
            content=_coerce_str(
                cfg_raw.get("content"),
                (
                    'window.PLEXICHAT_CONFIG = {{ serverUrl: "{origin}", '
                    'hideServerField: true, defaultTheme: "ocean", '
                    'version: "{version}" }};'
                ),
            ),
        ),
        invite_redirect=_coerce_bool(raw.get("invite_redirect"), True),
    )


__all__ = [
    "CacheControlConfig",
    "ConfigInjectionConfig",
    "GitLabConfig",
    "SecurityHeadersConfig",
    "StaticClientConfig",
    "StaticRateLimitConfig",
    "StaticRateLimitTier",
    "get_static_client_config",
]
