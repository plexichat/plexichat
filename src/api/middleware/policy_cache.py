"""Module-cached derived security policy with safe invalidation.

Several middleware layers rebuild the same derived values on every request:
the configured API prefix, the set of public endpoints under that prefix, the
docs path and the prefix-scoped path fragments used for webhook/password
gating. These are static until configuration changes, but re-deriving them
adds config reads and string building to every request in the hot band.

The values are cached in a :class:`VersionedConfigSnapshot`, so an unchanged
configuration is served from memory and an edit (or a new config loader) is
picked up on the very next access. The cache key also includes the identity of
the API config object, which makes monkeypatched configs in tests invalidate
the cache immediately instead of leaking a stale policy into a later test.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Optional, Tuple, cast

from src.core.config.snapshot import VersionedConfigSnapshot, config_source_version

_DEFAULT_PREFIX = "/api/v1"


@dataclass(frozen=True)
class StaticPolicy:
    """Derived, request-invariant routing policy."""

    api_prefix: str
    public_endpoints: FrozenSet[str]
    docs_path: str
    password_requirements_prefix: str
    webhook_execute_prefix: str


def _api_config():
    """Fetch the API config without importing it at module import time.

    Late binding keeps patches to ``src.api.config.get_api_config`` effective
    (the same call sites the middleware historically used).
    """
    import src.api.config as api_config

    return api_config.get_api_config()


def _config_version():
    """Cheap token that changes whenever any policy input changes.

    Folds in the shared config epoch (via ``config_source_version``) as
    well as this worker's loader id + file metadata: a change committed by
    a sibling worker/node (``config.set()``, which bumps the shared epoch)
    must retire every derived snapshot here -- the rate-limit bypass
    secret, the CORS allowlist, the admin-path candidates and the static
    routing policy -- even when this worker's own file copy and the
    ``api`` section are unchanged.  Keying only on the local loader/file
    (plus ``repr(api_cfg)``, which does not cover e.g. a revoked
    ``rate_limiting.bypass_secret``) served the revoked values on sibling
    workers until restart.  On a broker read failure the epoch token
    never repeats, so the snapshots fail closed and rebuild instead of
    replaying a stale gate.
    """
    try:
        api_cfg = _api_config()
    except Exception:
        api_cfg = None
    # Value-based, not identity-based: get_api_config() hands out a
    # detached copy on every read, so id(api_cfg) would differ on each
    # version check and force a needless rebuild even with no config
    # change. repr() is stable for equal APIConfig values.
    return config_source_version(repr(api_cfg))


def _build_policy() -> StaticPolicy:
    try:
        prefix = _api_config().api_prefix.rstrip("/") or _DEFAULT_PREFIX
    except Exception:
        prefix = _DEFAULT_PREFIX

    # Keep the literal (prefix-independent) entries in sync with the public
    # endpoint list in the authentication middleware.
    public = {
        f"{prefix}/auth/login",
        f"{prefix}/auth/register",
        f"{prefix}/auth/verify-email",
        f"{prefix}/auth/resend-verification",
        # Anonymous WebAuthn login-entry routes. Neither consumes a session:
        # the options endpoint takes a username and the authenticate endpoint
        # takes a challenge id + credential, and both carry strict decorator
        # limits (10/min and 5/min). Without this entry AuthenticationMiddleware
        # resolved any attached bearer token / cookie and set request.state.user,
        # so the rate-limit decorator keyed the brute-force bucket on that
        # account instead of the client IP. A caller holding several throwaway
        # accounts could rotate tokens and get a fresh budget per account.
        f"{prefix}/auth/passkeys/options/authenticate",
        f"{prefix}/auth/passkeys/authenticate",
        # Anonymous 2FA challenge (login completion): consumes only a body
        # challenge_token + code, never a session. Without this entry
        # AuthenticationMiddleware resolved any attached bearer token /
        # cookie and set request.state.user, so the rate limiter keyed the
        # strict 5/min route bucket on that account instead of the trusted IP.
        # A caller with several throwaway accounts could rotate tokens and
        # get a fresh bucket per account, defeating the brute-force cap.
        f"{prefix}/auth/2fa",
        # Anonymous password-reset routes. They carry strict per-IP caps in
        # DEFAULT_ROUTE_LIMITS just like login/register/resend. Leaving them out
        # made AuthenticationMiddleware resolve a supplied bearer token / cookie
        # and set request.state.user, so the rate limiter keyed the route bucket
        # on that user_id instead of the trusted IP. A caller with several
        # throwaway/unverified accounts could rotate tokens and get a fresh
        # 3/hour bucket per account, bypassing the cap from a single source.
        f"{prefix}/auth/password-reset/request",
        f"{prefix}/auth/password-reset/confirm",
        f"{prefix}/status",
        f"{prefix}/health",
        f"{prefix}/ready",
        # Public QR rendering: the handler never reads request.state.user and
        # carries a strict per-IP cap. Resolving an attached bearer token here
        # keyed that cap per account, so rotating throwaway accounts multiplied
        # the brute-force/DoS budget (same class as the auth routes above).
        f"{prefix}/qr",
        f"{prefix}/capabilities",
        f"{prefix}/version",
        f"{prefix}/auth/password-requirements",
        f"{prefix}/telemetry/csp-report",
        f"{prefix}/public/license/info",
        f"{prefix}/public/license/challenge",
        f"{prefix}/public/license/export",
        "/health",
        "/status",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/",
    }

    docs_path: Optional[str] = None
    try:
        from src.api.routes.docs import get_docs_config

        candidate = get_docs_config().path or "/docs/api"
        candidate = candidate if candidate.startswith("/") else f"/{candidate}"
        docs_path = candidate.rstrip("/")
    except Exception:
        docs_path = None

    return StaticPolicy(
        api_prefix=prefix,
        public_endpoints=frozenset(public),
        docs_path=docs_path or "",
        password_requirements_prefix=f"{prefix}/auth/password-requirements",
        webhook_execute_prefix=f"{prefix}/webhooks/",
    )


# ``get_static_policy()`` is the first call the authentication middleware makes
# on every HTTP request.  Its version token stats the config file, so repeating
# that check on every request is needless filesystem traffic on the hottest
# path.  A short staleness ceiling throttles the stat to at most once per
# window, matching the pattern used by the API-config snapshot.  Version
# identity (loader id, file mtime/size, API-config identity) still governs
# rebuilds, so an on-disk edit or ``config.setup()`` is observed on the next
# check after the ceiling and ``clear_static_policy_cache()`` stays immediate.
_POLICY_MAX_AGE_SECONDS = 5.0

_policy_snapshot = VersionedConfigSnapshot(
    cast(Callable[[], Dict[str, Any]], _build_policy),
    version_fn=_config_version,
    max_age=_POLICY_MAX_AGE_SECONDS,
)


def get_static_policy() -> StaticPolicy:
    """Return the current derived policy, rebuilding only when inputs change."""
    return cast(StaticPolicy, _policy_snapshot.snapshot())


def warm_static_policy_cache() -> None:
    """Prime the derived-policy snapshot off the request path (best-effort).

    ``get_static_policy()`` is the first call the authentication middleware
    makes on every HTTP request; on a cold process that call builds the whole
    policy (config reads, prefix derivation, docs-path resolution). Building it
    once here, after the server is listening, moves that one-off cost onto the
    worker thread so the first real request is a cache hit. Only the shared,
    request-invariant policy is primed: every authentication/authorization gate
    in the middleware still runs on each request exactly as before. Failures
    are logged and swallowed - the middleware derives the policy on demand if
    this did not run.
    """
    try:
        _policy_snapshot.snapshot()
    except Exception as e:
        try:
            import utils.logger as logger

            logger.debug(f"Startup warm-up static policy skipped: {e}")
        except Exception:
            pass


def clear_static_policy_cache() -> None:
    """Drop cached policy values (including admin paths, the rate-limit bypass and CORS origins) so the next access re-derives them."""
    _policy_snapshot.invalidate()
    _admin_paths_snapshot.invalidate()
    _rate_limit_bypass_snapshot.invalidate()
    _cors_origins_snapshot.invalidate()


def _build_admin_paths() -> Tuple[str, ...]:
    """Derive the request-invariant admin path candidates from static config.

    ``AuthenticationMiddleware`` used to read ``admin_ui.path`` and rebuild the
    prefix-scoped candidate tuple on every request. Both inputs are static until
    configuration changes, so derive them once in a snapshot keyed by the same
    config version token as the rest of the routing policy. The result is a
    tuple, so no caller can mutate the cached gate.
    """
    admin_path: Any = "/admin"
    try:
        import utils.config as config

        admin_path = config.get("admin_ui", {}).get("path", "/admin")
    except Exception:
        admin_path = "/admin"
    try:
        if not admin_path.startswith("/"):
            admin_path = f"/{admin_path}"
    except Exception:
        admin_path = "/admin"
    try:
        prefix = _api_config().api_prefix.rstrip("/") or _DEFAULT_PREFIX
    except Exception:
        prefix = _DEFAULT_PREFIX
    candidates = ["/admin", admin_path]
    if prefix:
        candidates.append(f"{prefix}{admin_path}")
    return tuple(dict.fromkeys(candidates))


_admin_paths_snapshot = VersionedConfigSnapshot(
    cast(Callable[[], Tuple[str, ...]], _build_admin_paths),
    version_fn=_config_version,
    max_age=_POLICY_MAX_AGE_SECONDS,
)


def get_admin_paths() -> Tuple[str, ...]:
    """Return the cached, request-invariant admin path candidates."""
    return cast(Tuple[str, ...], _admin_paths_snapshot.snapshot())


def _rate_limit_bypass_version() -> Tuple[Any, ...]:
    """Version token for the cached rate-limit bypass secret.

    The shared policy version already covers the config loader, its file and
    the API config value. Fold in the identity of ``utils.config.get`` as well:
    a monkeypatched getter supplies its own config, and the cached secret must
    follow that swap immediately instead of leaking the previous value into a
    later request.
    """
    base = _config_version()
    try:
        import utils.config as config

        getter = getattr(config, "get", None)
    except Exception:
        getter = None
    return base + (id(getter),)


def _build_rate_limit_bypass_secret() -> Tuple[str, ...]:
    """Derive the static rate-limit bypass secret from config.

    ``get_user_info_from_request`` used to read ``rate_limiting.bypass_secret``
    from config on every request only to compare it with the client's
    ``X-RateLimit-Bypass`` header. The secret is static until config changes,
    so derive it once in a version-keyed snapshot. The constant-time comparison
    itself stays in the middleware and still runs on every request.

    An absent/empty secret is represented as ``""`` rather than ``None``: the
    snapshot treats ``None`` as "not cached yet", so caching ``None`` would
    rebuild on every access. Both values are falsy at the ``if bypass_secret:``
    gate, so the bypass behaviour is unchanged. Keeping the value in a
    one-element tuple, as the DEV side did, makes the normal no-secret case a
    cache hit too, while the string normalisation keeps the public getter's
    return type stable.
    """
    try:
        import utils.config as config

        rl_config = config.get("rate_limiting", {}) or {}
    except Exception:
        return ("",)
    if not isinstance(rl_config, dict):
        return ("",)
    secret = rl_config.get("bypass_secret")
    return (str(secret) if secret else "",)


# Both branches named this loader differently; keep the FIX branch's name as
# an alias of the single combined implementation so neither call site is lost.
_build_bypass_secret = _build_rate_limit_bypass_secret

_rate_limit_bypass_snapshot = VersionedConfigSnapshot(
    cast(Callable[[], Tuple[str, ...]], _build_rate_limit_bypass_secret),
    version_fn=_rate_limit_bypass_version,
    max_age=_POLICY_MAX_AGE_SECONDS,
)
# The FIX branch invalidated this snapshot under the shorter name; both names
# point at the same object, so either invalidation call clears the same cache.
_bypass_secret_snapshot = _rate_limit_bypass_snapshot


def get_rate_limit_bypass_secret() -> str:
    """Return the cached, request-invariant rate-limit bypass secret."""
    snapshot = cast(Tuple[str, ...], _rate_limit_bypass_snapshot.snapshot())
    return snapshot[0]


def _cors_origins_version() -> Tuple[Any, ...]:
    """Version token for the cached CSRF CORS origins allowlist.

    Mirrors the rate-limit bypass token: fold the identity of ``utils.config.get``
    into the shared policy version so a monkeypatched getter is picked up on the
    next access instead of leaking a stale allowlist into a later request.
    """
    base = _config_version()
    try:
        import utils.config as config

        getter = getattr(config, "get", None)
    except Exception:
        getter = None
    # Hold the getter object itself rather than ``id(getter)``: a pytest
    # monkeypatch installs a fresh callable per test, and an ``id`` can be
    # recycled once the previous callable is collected, which would make a
    # different patched allowlist look unchanged and leak a stale gate.
    # Keeping the object alive both prevents id recycling and makes the
    # version compare by function identity.
    return base + (getter,)


def _build_cors_origins() -> Tuple[str, ...]:
    """Derive the request-invariant CORS origins allowlist from static config.

    ``AuthenticationMiddleware._origin_allowed`` used to read ``api.cors_origins``
    from config on every cookie-authenticated mutating request before matching
    the presented Origin/Referer. That input is static until configuration
    changes, so derive it once in a version-keyed snapshot. The exact-match
    comparison itself stays in the middleware and still runs on every request.
    """
    try:
        import utils.config as config

        origins = config.get("api", {}).get("cors_origins", []) or []
    except Exception:
        return ()
    if isinstance(origins, str):
        origins = [origins]
    if not isinstance(origins, (list, tuple)):
        return ()
    return tuple(str(o) for o in origins if o)


_cors_origins_snapshot = VersionedConfigSnapshot(
    cast(Callable[[], Tuple[str, ...]], _build_cors_origins),
    version_fn=_cors_origins_version,
    max_age=_POLICY_MAX_AGE_SECONDS,
)


def get_cors_origins() -> Tuple[str, ...]:
    """Return the cached, request-invariant CORS origins allowlist."""
    return cast(Tuple[str, ...], _cors_origins_snapshot.snapshot())


def clear_cors_origins_cache() -> None:
    """Drop the cached allowlist so the next access re-reads config."""
    _cors_origins_snapshot.invalidate()


__all__ = [
    "StaticPolicy",
    "clear_cors_origins_cache",
    "clear_static_policy_cache",
    "get_admin_paths",
    "get_cors_origins",
    "get_rate_limit_bypass_secret",
    "get_static_policy",
    "warm_static_policy_cache",
]
