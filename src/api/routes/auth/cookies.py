"""
Session cookie helpers.

Implements the HttpOnly-cookie half of Plexichat's dual-mode authentication.

M9: the session token is delivered to browsers ONLY as an HttpOnly cookie
that JavaScript cannot read, so an XSS payload cannot exfiltrate a
long-lived credential. The JSON body of login/register/refresh/2FA/OAuth/
passkey success responses carries NO raw token by default — only a status
marker and the session lifetime (``expires_in``, mirroring the cookie
Max-Age). A raw bearer token is returned in the body SOLELY when a
non-browser client explicitly opts in with the
``X-Plexichat-Token-Mode: bearer`` request header (bots/CLI/self-test —
callers that cannot persist cookies).

Cookie-authenticated requests are CSRF-protected: the API middleware only
honours the cookie for state-changing methods when the client's
``X-Plexichat-Request`` marker header is present (custom headers cannot be
attached cross-origin without a CORS preflight approval).
"""

import time
from typing import Optional

from fastapi import Request, Response

try:
    import utils.config as config
except ImportError:  # pragma: no cover - config always available in practice
    config = None

# Base name of the session credential cookie.  The wire name adds the
# ``__Host-`` prefix whenever the cookie is Secure; see
# :func:`session_cookie_name`.  The unprefixed name is still accepted on
# input (and cleared) so sessions minted before the prefix switch survive.
SESSION_COOKIE_NAME = "plexichat_token"
SESSION_COOKIE_HOST_PREFIX = "__Host-"


def _auth_config() -> dict:
    try:
        return (config.get("authentication", {}) or {}) if config else {}
    except Exception:
        return {}


def _sessions_config() -> dict:
    return _auth_config().get("sessions", {}) or {}


def _now_ms() -> int:
    return int(time.time() * 1000)


# Fallback session lifetime used when no explicit expiry is known. Kept at
# the historical 720h default so junk config resolves exactly as before.
_DEFAULT_EXPIRE_HOURS = 720
# One year: far above the shipped 168h/720h defaults, far below any value
# that could overflow a cookie Max-Age or masquerade as a permanent session.
_MAX_EXPIRE_HOURS = 8760
# Epoch-ms ceiling (year 2100), mirroring MAX_EXPIRY_MS in core.auth.tokens:
# an explicit session expiry past this is malformed auth context, not a
# lifetime to advertise.
_MAX_EXPIRY_MS = 4_102_444_800_000


def _bounded_expire_hours(value: object) -> int:
    """Resolve ``expire_hours`` only inside ``[1, _MAX_EXPIRE_HOURS]``.

    Fail closed to the default for malformed values (bool/None/junk/
    non-finite -- ``int(float("inf"))`` raises ``OverflowError``, which the
    old ``(TypeError, ValueError)`` catch missed) and for validly typed but
    out-of-range values alike, mirroring
    ``OAuthStateManager._config_int_in_range`` for the OAuth state TTL.
    """
    if isinstance(value, bool) or value is None:
        return _DEFAULT_EXPIRE_HOURS
    try:
        resolved = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return _DEFAULT_EXPIRE_HOURS
    return resolved if 1 <= resolved <= _MAX_EXPIRE_HOURS else _DEFAULT_EXPIRE_HOURS


def session_cookie_max_age(expires_at_ms: Optional[int] = None) -> int:
    """Cookie lifetime in seconds.

    When the caller knows the session's absolute expiry (epoch ms) it MUST
    pass it: a session on a trusted device lives ``trusted_expire_hours``,
    which is longer than the shared ``expire_hours`` default, so advertising
    the default would expire (and delete) a trusted credential early.
    Without an explicit expiry the configured ``expire_hours`` is used, as
    before.
    """
    if expires_at_ms is not None:
        try:
            resolved_ms = int(expires_at_ms)
        except (TypeError, ValueError, OverflowError):
            # An explicit but malformed/foreign expiry is untrusted auth
            # context: fail closed with a near-immediate expiry rather than
            # silently advertising the (much longer) configured default.
            return 1
        if resolved_ms > _MAX_EXPIRY_MS:
            # Absurd far-future expiry (past the year-2100 ceiling the token
            # parsers use): same malformed-context handling, never an
            # unbounded Max-Age.
            return 1
        return max(1, (resolved_ms - _now_ms()) // 1000)
    expire_hours = _bounded_expire_hours(
        _sessions_config().get("expire_hours", _DEFAULT_EXPIRE_HOURS)
    )
    return expire_hours * 3600


def session_expiry_seconds(session: Optional[object]) -> int:
    """Credential lifetime for a freshly created ``Session`` object.

    Auth routes hold the new ``Session`` on the login/register/2FA result;
    deriving the lifetime from its ``expires_at`` keeps the cookie Max-Age
    and the body's ``expires_in`` in step with the (possibly trusted-device)
    row instead of the shared ``expire_hours`` default.
    """
    expires_at = getattr(session, "expires_at", None) if session is not None else None
    return session_cookie_max_age(expires_at)


def session_cookie_secure() -> bool:
    """Whether cookies carry the Secure flag.

    Secure-by-default: the long-lived HttpOnly session credential must not
    travel over plain HTTP unless an operator explicitly opts out with
    ``authentication.security.session_cookie_secure: false`` (intended for
    localhost / plain-HTTP dev deployments only).
    """
    try:
        return bool(
            _auth_config().get("security", {}).get("session_cookie_secure", True)
        )
    except Exception:
        return True


def session_cookie_name() -> str:
    """Wire name of the session cookie for the current configuration.

    RFC 6265bis cookie prefixes: a ``__Host-`` cookie is only accepted by
    the browser when it is ``Secure``, host-only (no ``Domain``) and
    ``Path=/`` -- exactly the attributes :func:`set_session_cookie` already
    uses.  The prefix is a hard boundary the cookie jar enforces itself: a
    sibling or parent domain cannot plant (or overwrite) a cookie with that
    name, which closes cookie-tossing/session-fixation attacks that a plain
    host-only cookie name is exposed to.

    The prefix is dropped when an operator explicitly opts out of
    ``Secure`` for plain-HTTP development: browsers reject ``__Host-``
    cookies that are not Secure, so keeping it there would silently discard
    the session cookie altogether.
    """
    if session_cookie_secure():
        return f"{SESSION_COOKIE_HOST_PREFIX}{SESSION_COOKIE_NAME}"
    return SESSION_COOKIE_NAME


def session_cookie_names() -> tuple[str, ...]:
    """Every name the session credential may be stored under.

    The host-locked ``__Host-`` variant comes first: a request must never
    let a Domain-scoped legacy cookie shadow the trusted credential.  Both
    names are always returned -- a cookie minted before the prefix switch
    (or while Secure was disabled) must stay readable and clearable.
    """
    return (
        f"{SESSION_COOKIE_HOST_PREFIX}{SESSION_COOKIE_NAME}",
        SESSION_COOKIE_NAME,
    )


# M9: explicit non-browser opt-in for receiving the raw session token in
# the JSON body. Browsers (the default) get the token ONLY via the
# HttpOnly cookie; JS-readable bodies never carry it, so XSS cannot steal
# a long-lived credential out of a login/register/refresh response.
TOKEN_IN_BODY_HEADER = "X-Plexichat-Token-Mode"
TOKEN_IN_BODY_BEARER = "bearer"


def wants_token_in_body(request: Optional[Request]) -> bool:
    """Whether the caller explicitly requested a raw bearer token in the body.

    Only a literal ``X-Plexichat-Token-Mode: bearer`` header opts in
    (case-insensitive value). Anything else — including a missing header —
    means cookie flow: the token travels solely via the HttpOnly cookie.
    """
    try:
        if request is None:
            return False
        return (
            request.headers.get(TOKEN_IN_BODY_HEADER) or ""
        ).strip().lower() == TOKEN_IN_BODY_BEARER
    except Exception:
        return False


def session_token_for_response(
    request: Optional[Request], token: Optional[str]
) -> Optional[str]:
    """Return the raw token for the JSON body iff the caller opted in.

    M9: cookie-flow responses MUST pass the minted token through here so
    the body carries ``None`` while the HttpOnly cookie (set separately
    via :func:`set_session_cookie`) remains the sole credential channel.
    """
    if not token:
        return None
    return token if wants_token_in_body(request) else None


def set_session_cookie(
    response: Response, token: str, max_age: Optional[int] = None
) -> None:
    """Attach the HttpOnly session cookie to a successful auth response.

    ``max_age`` should be the session's own remaining lifetime (see
    :func:`session_expiry_seconds`); omitting it falls back to the
    configured default.
    """
    response.set_cookie(
        key=session_cookie_name(),
        value=token,
        max_age=max_age if max_age is not None else session_cookie_max_age(),
        httponly=True,
        secure=session_cookie_secure(),
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Remove every stored variant of the session cookie.

    Both the legacy unprefixed name and the ``__Host-`` variant are cleared:
    a jar can hold either after a configuration change.  The legacy clear
    follows the current configuration (like its issuance), while the
    ``__Host-`` clear always carries ``Secure`` -- that variant can only
    have been created over HTTPS, and a non-Secure deletion may not remove
    it from the browser's secure cookie store.
    """
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=session_cookie_secure(),
        samesite="lax",
    )
    response.delete_cookie(
        key=f"{SESSION_COOKIE_HOST_PREFIX}{SESSION_COOKIE_NAME}",
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )


def get_session_token_from_cookies(cookies: Optional[dict]) -> Optional[str]:
    """Extract the raw session token from a request cookie jar.

    The host-locked ``__Host-`` cookie wins over the legacy unprefixed name
    so a Domain-scoped cookie planted by a sibling subdomain can never
    shadow the real credential.
    """
    if not cookies:
        return None
    for name in session_cookie_names():
        token = cookies.get(name)
        if isinstance(token, str) and token:
            return token
    return None


__all__ = [
    "SESSION_COOKIE_HOST_PREFIX",
    "SESSION_COOKIE_NAME",
    "TOKEN_IN_BODY_HEADER",
    "session_cookie_max_age",
    "session_cookie_name",
    "session_cookie_names",
    "session_expiry_seconds",
    "session_cookie_secure",
    "set_session_cookie",
    "clear_session_cookie",
    "get_session_token_from_cookies",
    "wants_token_in_body",
    "session_token_for_response",
]
