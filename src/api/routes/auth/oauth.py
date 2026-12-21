from src.core.security.hardening import require_https_url
import base64
import hashlib
import hmac as hmac_module
import json as _json
import re
import secrets as _secrets
import threading
import time
import http.client
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple, cast
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

import src.api as api
import utils.logger as logger
from src.api.schemas.auth import OAuthLoginResponse, OAuthCallbackRequest, LoginResponse
from src.api.schemas.common import ErrorResponse
from src.core.auth.models import AuthStatus
from .helpers import _user_to_response
from .cookies import (
    set_session_cookie,
    session_cookie_secure,
    session_expiry_seconds,
    session_token_for_response,
)
from .oauth_config import OAUTH_PROVIDERS
from src.core.auth.oauth import (
    OAuthStateManager,
    create_oauth_state,
    verify_oauth_state,
    verify_oauth_nonce,
    verify_pkce,
)
from src.core.database.cache.request_local import coalesced_cache_get
from src.utils.security import DiscardingCookieJar

try:
    import jwt as _jwt  # PyJWT -- pinned ID-token signature verification
except ImportError:  # pragma: no cover -- security control fails closed without it
    _jwt = None

try:
    import utils.config as config_util
except ImportError:
    config_util = None

try:
    from src.utils.net import get_client_ip as _oauth_get_client_ip
except ImportError:  # pragma: no cover
    _oauth_get_client_ip = None

router = APIRouter()

# Every failure in the OAuth state / state-cookie gate returns this ONE static
# message. ``verify_oauth_state`` deliberately returns distinct internal
# reasons ("Invalid state token" vs "State token already used"/"State token
# expired"/"provider mismatch"/"redirect URI mismatch"), but echoing them to
# an unauthenticated callback caller is an existence oracle: it lets anyone
# who supplies a guessed or intercepted state token learn whether it ever
# existed and, if so, what happened to it. The detailed reason stays in the
# server-side log (where operators need it); the client only ever sees this
# uniform response.
_OAUTH_STATE_FAILURE_MESSAGE = "Security verification failed"

# The login core returns fine-grained ``AuthResult.message`` values for distinct
# account states ("Age verification required", "Account locked", "Account is
# scheduled for deletion", "User creation failed", registration validation
# errors, ...). The callback used to echo that string verbatim and even derive
# the HTTP status from its text, so a caller holding a provider assertion for a
# victim could enumerate that account's state. Give every FAILED verdict the
# same static 401 body -- the uniform answer the password, passkey and 2FA
# login routes already use -- while keeping the exact reason in an internal log.
_OAUTH_LOGIN_FAILURE_MESSAGE = "Authentication required"


# ----------------------------- redirect_uri allow-list -----------------------------
#
# SECURITY: ``redirect_uri`` is supplied by the caller (effectively the
# browser) and is later round-tripped to the IdP and back to us. If we
# accept any URI the user gives us we hand them an open redirector
# and a token-replay primitive.
#
# The allow-list is built once at module load from two sources:
#   1. ``oauth.<provider>.allowed_redirect_uris`` config list.
#   2. The default localhost dev origin (127.0.0.1:8000 / [::1]:8000)
#      which is only accepted when ``oauth.allow_localhost_redirects``
#      is explicitly enabled (opt-in; disabled by default so production
#      deployments do not silently accept dev loopback redirects).
def _provider_allowed_redirects(
    provider: str, oauth_config: Optional[Dict[str, Any]] = None
) -> List[str]:
    if oauth_config is None:
        if not config_util:
            return []
        oauth_cfg = config_util.get("oauth", {}) or {}
    else:
        oauth_cfg = oauth_config or {}
    provider_cfg = oauth_cfg.get(provider, {}) or {}
    out = list(provider_cfg.get("allowed_redirect_uris", []) or [])
    if oauth_cfg.get("allow_localhost_redirects", False):
        out.extend(
            [
                "http://127.0.0.1:8000",
                "http://localhost:8000",
                "https://127.0.0.1:8000",
                "https://localhost:8000",
            ]
        )
    return out


# Characters that only make sense to wildcard/regex allow-list engines. A
# redirect URI is a literal callback address; accepting a pattern would turn
# the allow-list into an open redirector and a code-interception primitive.
_REDIRECT_PATTERN_CHARS = frozenset("*[]{}()|\\^$+")


def _redirect_uri_is_allowed(
    provider: str, redirect_uri: str, oauth_config: Optional[Dict[str, Any]] = None
) -> bool:
    """Strict, literal exact-string allow-list comparison.

    No substring matching, no glob, no ``startswith`` and — critically — no
    trailing-slash folding or case folding. A single mistyped character, an
    extra path segment or a look-alike subdomain MUST reject. Registered
    entries containing wildcard metacharacters are never treated as patterns.
    """
    if not isinstance(redirect_uri, str) or not redirect_uri:
        return False
    if any(ch in redirect_uri for ch in _REDIRECT_PATTERN_CHARS):
        return False
    for candidate in _provider_allowed_redirects(provider, oauth_config):
        if not isinstance(candidate, str) or any(
            ch in candidate for ch in _REDIRECT_PATTERN_CHARS
        ):
            continue
        # Deliberately plain equality: no rstrip(), no normalisation at all.
        if candidate == redirect_uri:
            return True
    return False


# RFC 7636 code_challenge grammar: 43-128 unreserved characters.
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")

# Short-lived HttpOnly cookie binding the OAuth state to the browser that
# started the flow (mitigates login CSRF: an attacker page can supply a
# state value in the callback POST, but cannot plant the matching cookie
# on our origin). Scoped tightly to the OAuth endpoints.
OAUTH_STATE_COOKIE = "plexichat_oauth_state"


# The callback body is public and its fields are round-tripped to the IdP's
# token endpoint (``code``), compared against a stored state (``state``) and
# hashed for PKCE (``code_verifier``). Unbounded strings here meant an
# anonymous caller could make us forward megabytes to the provider or hash
# arbitrary-size inputs. These are generous ceilings over real-world values.
MAX_OAUTH_CODE_LENGTH = 4096
MAX_OAUTH_STATE_LENGTH = 512
MAX_OAUTH_VERIFIER_LENGTH = 256

# RFC 7636 code_verifier alphabet: unreserved ASCII characters only. The core
# ``verify_pkce`` hashes with ``code_verifier.encode("ascii")``; a verifier
# carrying non-ASCII/control characters or surrounding whitespace raises
# there and escapes the route as an unhandled 500 instead of the intended 400.
# Reject anything outside the alphabet at the trust boundary. Length stays
# governed by ``MAX_OAUTH_VERIFIER_LENGTH`` and ``verify_pkce``'s (configurable)
# bounds so a deployment that widens the RFC range is not broken here.
_PKCE_VERIFIER_CHARS_RE = re.compile(r"^[A-Za-z0-9\-._~]+$")


def _bounded_oauth_field(value: object, field: str, maximum: int) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    if not text:
        raise ValueError(f"{field} is required")
    if len(text) > maximum:
        raise ValueError(f"{field} exceeds maximum length of {maximum}")
    return text


def _log_safe_redirect_uri(value: object) -> str:
    """Return a caller-supplied redirect_uri safe to interpolate in a log.

    ``redirect_uri`` is a full, caller-supplied URL. On the login-init
    route it is an unvalidated string and can carry HTTP userinfo
    (``user:password@host``) plus token-bearing query parameters. Writing
    it verbatim to the log sink persists live credentials (CWE-532). The
    shared webhook redactor strips userinfo/query/fragment while keeping
    scheme, host and path so operators still see which callback failed.
    """
    from src.core.webhooks.url_safety import redact_url

    return redact_url(value if isinstance(value, str) else str(value or ""))


# A token endpoint response is attacker-influenced (a stolen authorization
# code is POSTed straight to it) and can echo access/id/refresh tokens, PII or
# internal error detail. Never interpolate the raw body/payload into a log
# line (CWE-532). These helpers emit only structural metadata: response keys
# and the short, enumerated OAuth ``error`` value.
_MAX_LOGGED_ERROR_CODE_LENGTH = 64


def _safe_error_code(value: object) -> str:
    if isinstance(value, str) and 0 < len(value) <= _MAX_LOGGED_ERROR_CODE_LENGTH:
        return value
    return "unspecified"


def _safe_token_result_summary(token_result: object) -> str:
    """Log-safe summary of an IdP token response (keys + error code only)."""
    if not isinstance(token_result, dict):
        return "non-dict response"
    keys = sorted(str(key) for key in token_result.keys())
    return f"keys={keys} error={_safe_error_code(token_result.get('error'))}"


def _safe_upstream_error_summary(response: object) -> str:
    """Log-safe summary of an IdP HTTP error (status + error code only)."""
    status = getattr(response, "status_code", "?")
    error_code = "unspecified"
    try:
        payload = response.json()  # type: ignore[attr-defined]
        if isinstance(payload, dict):
            error_code = _safe_error_code(payload.get("error"))
    except Exception:
        pass
    return f"status={status} error={error_code}"


# ------------------------------- ID token claims --------------------------------
#
# The IdP token endpoint is trusted over TLS, but the returned ``id_token`` is
# still attacker-influenced data (a stolen code or a compromised client can
# submit one). Decode it under hard size limits and reject alg confusion plus
# unbounded/missing time, audience and issuer claims before it drives a login.
MAX_ID_TOKEN_LENGTH = 8192
MAX_ID_TOKEN_CLAIM_LENGTH = 512
ID_TOKEN_CLOCK_SKEW_SECONDS = 30
ID_TOKEN_MAX_LIFETIME_SECONDS = 86_400
# Asymmetric algorithms only. ``none`` and symmetric algorithms (HS*) are the
# classic alg-confusion primitives and are never accepted.
ID_TOKEN_ALLOWED_ALGS = frozenset({"RS256", "ES256", "PS256"})
# Pinned signing-key sources for the OIDC providers that issue ID tokens. The
# untrusted ``kid`` from a token is only a *selector* for a key in the JWKS
# fetched from one of these hardcoded, HTTPS-only endpoints. It is never used
# to build a URL, open a file, or supply key material, so a crafted header
# cannot trigger arbitrary file/URL fetches or key injection. A provider with
# no pinned source (e.g. plain OAuth GitHub) cannot verify an ID token and is
# therefore refused one -- fail closed.
OIDC_JWKS_URLS = {
    "google": "https://www.googleapis.com/oauth2/v3/certs",
    "microsoft": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
    "gitlab": "https://gitlab.com/oauth/discovery/keys",
}
# Headers that can redirect key resolution to attacker-controlled material.
# None of the pinned providers use them; reject instead of silently ignoring.
_UNSAFE_ID_TOKEN_HEADERS = frozenset({"jku", "jwk", "x5u", "x5c"})
OIDC_EXPECTED_ISSUERS = {
    "google": ("https://accounts.google.com", "accounts.google.com"),
    "gitlab": ("https://gitlab.com",),
}
_MICROSOFT_ISSUER_RE = re.compile(
    r"^https://login\.microsoftonline\.com/[0-9a-fA-F-]{8,}/v2\.0$"
    r"|^https://sts\.windows\.net/[0-9a-fA-F-]{8,}/$"
)
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


# --------------------------- JWKS response bounds ---------------------------
#
# PyJWKClient.fetch_data() calls ``json.load(response)`` on urllib's HTTP
# response. The client's ``timeout`` bounds the socket, not the body: there is
# no Content-Length check, no streaming read cap and no keys-array validation.
# A compromised pinned provider (or a MITM on a misconfigured host) could serve
# a multi-megabyte but otherwise valid JWKS and make every verification parse
# and retain it. Bound the body BEFORE json parsing and fail closed on any
# violation. Real provider sets are a few KB, so these ceilings are generous.
_JWKS_MAX_BODY_BYTES = 512 * 1024
_JWKS_MAX_KEYS = 64
_JWKS_READ_CHUNK_BYTES = 8192


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep key resolution on the pinned HTTPS URL (mirrors PyJWT's guard)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_bounded_jwks_body(response: Any) -> bytes:
    """Read a JWKS body with a Content-Length check and a streaming read cap."""
    headers = getattr(response, "headers", None)
    declared = headers.get("Content-Length") if headers is not None else None
    if declared is not None:
        try:
            declared_bytes = int(declared)
        except (TypeError, ValueError):
            raise ValueError("JWKS response has an invalid Content-Length")
        if declared_bytes > _JWKS_MAX_BODY_BYTES:
            raise ValueError("JWKS response exceeds the body size limit")
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = response.read(_JWKS_READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > _JWKS_MAX_BODY_BYTES:
            raise ValueError("JWKS response exceeds the body size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _validate_jwks_document(body: bytes) -> Dict[str, Any]:
    """Parse a bounded JWKS body and validate the keys array shape/count."""
    document = _json.loads(body)
    if not isinstance(document, dict):
        raise ValueError("JWKS response is not a JSON object")
    keys = document.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS response has no keys array")
    if len(keys) > _JWKS_MAX_KEYS:
        raise ValueError("JWKS response contains too many keys")
    if any(not isinstance(key, dict) for key in keys):
        raise ValueError("JWKS response contains a malformed key entry")
    return document


class _BoundedFetchJWKSClientMixin:
    """PyJWKClient.fetch_data replacement that bounds and validates the body.

    The attributes below are supplied by the PyJWKClient base class this mixin
    is combined with at runtime; declaring them here keeps the mixin
    type-checkable on its own.
    """

    uri: str
    headers: Dict[str, str]
    ssl_context: Any
    timeout: Any
    jwk_set_cache: Any

    def fetch_data(self) -> Any:
        try:
            request = urllib.request.Request(url=self.uri, headers=self.headers)
            handlers: List[Any] = [_NoRedirectHandler()]
            if self.ssl_context is not None:
                handlers.append(urllib.request.HTTPSHandler(context=self.ssl_context))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(request, timeout=self.timeout) as response:
                body = _read_bounded_jwks_body(response)
            jwk_set = _validate_jwks_document(body)
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            raise getattr(_jwt, "PyJWKClientConnectionError", RuntimeError)(
                f'Fail to fetch bounded data from the url, err: "{exc}"'
            ) from exc
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
        self._last_successful_fetch = time.monotonic()
        return jwk_set


_BOUNDED_JWKS_CLIENT_CLASSES: Dict[Any, Any] = {}
_BOUNDED_JWKS_CLASSES_LOCK = threading.Lock()


def _bounded_jwks_client_class(base_cls: Any) -> Any:
    """Return a bounded-fetch subclass of ``base_cls`` (one per class object)."""
    with _BOUNDED_JWKS_CLASSES_LOCK:
        cls = _BOUNDED_JWKS_CLIENT_CLASSES.get(base_cls)
        if cls is None:
            cls = type(
                "_BoundedPyJWKClient", (_BoundedFetchJWKSClientMixin, base_cls), {}
            )
            _BOUNDED_JWKS_CLIENT_CLASSES[base_cls] = cls
        return cls


# --------------------------- JWKS key/caching layer ---------------------------
#
# PyJWKClient owns both the bounded JWK-set TTL cache and the unknown-key
# refresh cooldown. Constructing one per verification (as the first version of
# this gate did) throws both away: every login refetches the pinned JWKS and an
# unknown ``kid`` forces another fetch on every request. Keep ONE bounded client
# per pinned provider so refreshes are throttled, cached keys expire (a revoked
# key cannot be reused indefinitely), and arbitrary kids cannot drive unbounded
# outbound requests. The per-key LRU tier is deliberately OFF: it has no TTL
# and would let a revoked key live until eviction.
_JWKS_CACHE_LIFESPAN_SECONDS = 300
_JWKS_REFRESH_COOLDOWN_SECONDS = 30
_JWKS_FETCH_TIMEOUT_SECONDS = 10

_OIDC_JWKS_CLIENTS: Dict[Tuple[str, Any], Any] = {}
_OIDC_JWKS_CLIENTS_LOCK = threading.Lock()


def _get_oidc_jwks_client(provider: str) -> Any:
    """Return the cached, bounded JWKS client for ``provider``, or None.

    The client class is part of the cache key so a test that patches
    ``_jwt.PyJWKClient`` gets its own isolated client rather than reusing a real
    one; in production there is a single class and one client per provider.
    Returns None (fail closed) when the provider has no pin or PyJWT is absent.
    """
    jwks_url = OIDC_JWKS_URLS.get(provider)
    if not jwks_url or _jwt is None:
        return None
    base_cls = _jwt.PyJWKClient
    client_cls = _bounded_jwks_client_class(base_cls)
    cache_key = (provider, client_cls)
    with _OIDC_JWKS_CLIENTS_LOCK:
        client = _OIDC_JWKS_CLIENTS.get(cache_key)
        if client is None:
            # Fail closed if a pin is ever changed to a non-HTTPS URL.
            require_https_url(jwks_url, "OIDC JWKS URL")
            client = client_cls(
                jwks_url,
                cache_keys=False,  # LRU tier has no TTL -> revoked-key reuse
                cache_jwk_set=True,  # bounded JWK-set cache with a TTL
                lifespan=_JWKS_CACHE_LIFESPAN_SECONDS,
                cooldown_duration=_JWKS_REFRESH_COOLDOWN_SECONDS,
                timeout=_JWKS_FETCH_TIMEOUT_SECONDS,
            )
            _OIDC_JWKS_CLIENTS[cache_key] = client
        return client


def _id_token_segment(segment: str) -> Dict[str, Any]:
    """Decode one bounded base64url JSON segment of an ID token."""
    if (
        not segment
        or len(segment) > MAX_ID_TOKEN_LENGTH
        or not _B64URL_RE.fullmatch(segment)
    ):
        raise ValueError("invalid base64url segment")
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    if len(raw) > MAX_ID_TOKEN_LENGTH:
        raise ValueError("oversized id_token segment")
    value = _json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("id_token segment is not a JSON object")
    return value


_ID_TOKEN_DECODE_CACHE_PREFIX = "oauth:id-token-decode:"


def _decode_id_token_for_request(
    id_token: Any,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Decode one ID token at most once per request.

    The nonce-bound callback derives the token twice: the live nonce gate
    decodes its base64url JSON segments, then claim validation and the
    trusted ``sub`` projection decode the identical token again. Both need
    the same ``(header, claims)``, so the parse is memoized in the
    per-request store. The key is a digest of the token rather than the
    token itself, so the bearer is never retained in the request memo.
    A malformed token still raises before anything is cached, leaving the
    nonce, signature and claim gates exactly as strict as before.
    """
    if not isinstance(id_token, str) or len(id_token) > MAX_ID_TOKEN_LENGTH:
        return _decode_id_token(id_token)
    digest = hashlib.sha256(id_token.encode("utf-8")).hexdigest()
    return coalesced_cache_get(
        _ID_TOKEN_DECODE_CACHE_PREFIX + digest,
        loader=lambda: _decode_id_token(id_token),
    )


def _decode_id_token(id_token: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return ``(header, claims)`` for a structurally valid ID token."""
    if (
        not isinstance(id_token, str)
        or not id_token
        or len(id_token) > MAX_ID_TOKEN_LENGTH
    ):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token"}},
        )
    parts = id_token.split(".")
    if len(parts) != 3 or not all(parts):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token"}},
        )
    try:
        return _id_token_segment(parts[0]), _id_token_segment(parts[1])
    except Exception:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token"}},
        )


def _verify_id_token_signature(
    id_token: str, provider: str, header: Dict[str, Any]
) -> None:
    """Verify an OIDC ID token's signature against its pinned JWKS endpoint.

    This is the trust boundary for the token's authorization claims: issuer,
    audience, subject and time are not trusted until this returns. (The OAuth
    nonce is a challenge compared against server-held state, never an
    authorization claim.) Fail closed on *every* failure -- missing pin,
    missing PyJWT, JWKS/network error, unknown or absent ``kid``, disallowed
    algorithm, or a bad signature. ``kid`` is a key selector for the pinned
    JWKS only; it is never treated as a URL/path or as key material itself.
    Verification uses constant-time crypto primitives (via PyJWT), and claim
    semantics are checked by :func:`_validate_id_token_claims` only after this
    gate succeeds.
    """
    refusal = HTTPException(
        status_code=401,
        detail={"error": {"code": 401, "message": "Invalid id_token signature"}},
    )
    if (
        not isinstance(id_token, str)
        or not id_token
        or len(id_token) > MAX_ID_TOKEN_LENGTH
    ):
        raise refusal
    if any(name in header for name in _UNSAFE_ID_TOKEN_HEADERS):
        logger.warning(f"Rejected id_token with key-injection header for {provider}")
        raise refusal

    try:
        client = _get_oidc_jwks_client(provider)
        if client is None:
            # No pinned key source (or no verifier library) => cannot authenticate.
            raise refusal
        if _jwt is None:
            # ``client`` implies PyJWT is importable, but state it explicitly so
            # the decode call below is never reached without a verifier.
            raise refusal
        signing_key = client.get_signing_key_from_jwt(id_token)
        # Verify the SIGNATURE ONLY. Claim checks (iss/aud/exp/sub/...) and the
        # nonce binding run in _validate_id_token_claims / the callback AFTER
        # this gate, so disable them here to avoid duplicate/contradictory
        # verdicts. ``verify_signature`` stays enabled -- it is the point.
        _jwt.decode(
            id_token,
            signing_key.key,
            algorithms=list(ID_TOKEN_ALLOWED_ALGS),
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
                "verify_sub": False,
                "verify_jti": False,
                "require": [],
            },
        )
    except HTTPException:
        raise
    except Exception:
        logger.warning(
            f"Rejected id_token whose signature could not be verified for {provider}"
        )
        raise refusal


def _claim_int(
    claims: Dict[str, Any], name: str, *, required: bool = True
) -> Optional[int]:
    value = claims.get(name)
    if value is None:
        if required:
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": f"Missing {name} claim"}},
            )
        return None
    # bool is a subclass of int but is never a valid NumericDate claim.
    if isinstance(value, bool) or not isinstance(value, int):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": f"Invalid {name} claim"}},
        )
    return value


def _issuer_is_expected(issuer: str, provider: str, provider_config: dict) -> bool:
    configured = provider_config.get("issuers") or provider_config.get("issuer")
    if configured:
        candidates = [configured] if isinstance(configured, str) else list(configured)
        # An explicit operator allow-list is authoritative: no silent fallback.
        return issuer in candidates
    expected = OIDC_EXPECTED_ISSUERS.get(provider)
    if expected and issuer in expected:
        return True
    if provider == "microsoft" and _MICROSOFT_ISSUER_RE.fullmatch(issuer):
        return True
    return False


def _validate_id_token_claims(
    header: Dict[str, Any],
    claims: Dict[str, Any],
    provider: str,
    client_id: str,
    id_token: str,
    oauth_config: Optional[Dict[str, Any]] = None,
) -> None:
    """Verify the signature, then reject unsafe/unbound ID token claims.

    Error messages deliberately avoid the word "nonce": the nonce binding gate
    runs first so callers can distinguish a nonce failure from a claim failure.
    """
    # SIGNATURE FIRST: none of the claim checks below is reached, and therefore
    # none of this data is trusted, until the token verifies against the
    # provider's pinned JWKS. Fail-closed lives in _verify_id_token_signature.
    _verify_id_token_signature(id_token, provider, header)

    alg = header.get("alg")
    if alg not in ID_TOKEN_ALLOWED_ALGS:
        logger.warning(f"Rejected id_token with algorithm {alg!r} for {provider}")
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token algorithm"}},
        )
    if "crit" in header:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Unsupported id_token header"}},
        )
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token header"}},
        )

    # A callback passes the per-request snapshot so this gate does not
    # re-read the same request-invariant config. Direct callers keep the
    # original fallback read.
    if oauth_config is None:
        oauth_config = config_util.get("oauth", {}) if config_util else {}
    provider_config = (
        (oauth_config.get(provider, {}) or {}) if isinstance(oauth_config, dict) else {}
    )

    issuer = claims.get("iss")
    if (
        not isinstance(issuer, str)
        or not issuer
        or len(issuer) > MAX_ID_TOKEN_CLAIM_LENGTH
        or not _issuer_is_expected(issuer, provider, provider_config)
    ):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token issuer"}},
        )

    expected_aud = provider_config.get("audience") or client_id
    audience = claims.get("aud")
    if isinstance(audience, str):
        audiences = [audience]
    elif (
        isinstance(audience, list)
        and 1 <= len(audience) <= 10
        and all(
            isinstance(item, str) and len(item) <= MAX_ID_TOKEN_CLAIM_LENGTH
            for item in audience
        )
    ):
        audiences = audience
    else:
        audiences = []
    if not audiences or expected_aud not in audiences:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token audience"}},
        )

    # OIDC Core 1.0 section 2: when ``aud`` lists more than one audience the
    # token is only acceptable if an ``azp`` (authorized party) claim is
    # present and names THIS client. The exact ``expected_aud in audiences``
    # check above is not enough on its own -- a token minted for a different
    # client that merely lists our client_id as a secondary audience would
    # otherwise be accepted at the callback (audience confusion / token
    # substitution). Single-audience tokens remain bound by the check above.
    if len(audiences) > 1:
        azp = claims.get("azp")
        azp_ok = (
            isinstance(azp, str)
            and isinstance(client_id, str)
            and bool(azp)
            and len(azp) <= MAX_ID_TOKEN_CLAIM_LENGTH
            and azp.isascii()
            and client_id.isascii()
            and hmac_module.compare_digest(azp, client_id)
        )
        if not azp_ok:
            raise HTTPException(
                status_code=401,
                detail={
                    "error": {
                        "code": 401,
                        "message": "Invalid id_token authorized party",
                    }
                },
            )

    now = int(time.time())
    exp = cast(int, _claim_int(claims, "exp"))
    iat = cast(int, _claim_int(claims, "iat"))
    nbf = _claim_int(claims, "nbf", required=False)
    if exp <= now - ID_TOKEN_CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Expired id_token"}},
        )
    if exp > now + ID_TOKEN_MAX_LIFETIME_SECONDS:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token expiry"}},
        )
    if iat > now + ID_TOKEN_CLOCK_SKEW_SECONDS or exp <= iat:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token issued-at"}},
        )
    if nbf is not None and nbf > now + ID_TOKEN_CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token not-before"}},
        )

    subject = claims.get("sub")
    if (
        not isinstance(subject, str)
        or not subject
        or len(subject) > MAX_ID_TOKEN_CLAIM_LENGTH
    ):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token subject"}},
        )
    presented_nonce = claims.get("nonce")
    if presented_nonce is not None and (
        not isinstance(presented_nonce, str)
        or len(presented_nonce) > MAX_OAUTH_STATE_LENGTH
    ):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid id_token claim value"}},
        )


async def _validate_id_token_claims_off_loop(
    header: Dict[str, Any],
    claims: Dict[str, Any],
    provider: str,
    client_id: str,
    id_token: str,
    oauth_config: Optional[Dict[str, Any]] = None,
) -> None:
    """Run ID-token validation where its blocking JWKS fetch cannot stall the loop.

    ``_validate_id_token_claims`` starts with the pinned-JWKS signature check.
    On a cache miss (cold start, TTL expiry, unknown ``kid``) ``PyJWKClient``
    fetches the JWKS with blocking ``urllib`` -- DNS, connect and read, bounded
    only by the client's 10 s timeout -- so calling it inline from the async
    callback froze every other task on the worker for the whole fetch. Dispatch
    it to the threadpool, the same treatment the media proxy's DNS screening
    gets. The function touches no event-loop-bound state, and exceptions
    (``HTTPException`` included) propagate unchanged through the threadpool.
    """
    await run_in_threadpool(
        _validate_id_token_claims,
        header,
        claims,
        provider,
        client_id,
        id_token,
        oauth_config,
    )


def _normalized_positive_int_external_id(value: Any) -> Optional[str]:
    """Normalize a provider user id that must be a positive integer.

    GitHub and GitLab user ids are positive integers (the GitLab OIDC
    ``sub`` is the string form of the same id). Accept only that shape --
    an ``int`` > 0 or a decimal string of one, normalized -- and return
    ``None`` for anything else (missing/None, zero, negative, boolean,
    float, or non-numeric), so callers leave ``external_id`` as ``None``
    and the fail-closed missing-identity gate rejects the login. Never
    ``str(value)`` unguarded: ``str(None)``/``str(True)`` manufacture the
    shared literal identities ``"None"``/``"True"`` that would link every
    such response to the first local account created under them.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return str(value)
    if (
        isinstance(value, str)
        and value.isascii()
        and value.isdigit()
        and int(value) > 0
    ):
        return str(int(value))
    return None


def _normalized_opaque_string_external_id(value: Any) -> Optional[str]:
    """Normalize a provider user id that must be an opaque string.

    Google's ``sub`` and Microsoft Graph's ``id`` are opaque non-empty
    strings. Accept only that shape -- a bounded ``str`` carrying no
    whitespace or control characters and not a stringified missing-value
    literal -- and return ``None`` for anything else (missing/None,
    boolean, number, list/dict, empty/blank, or over-long), so callers
    leave ``external_id`` as ``None`` and the fail-closed missing-identity
    gate rejects the login. A non-string id is truthy, so it would
    otherwise pass that gate: the ID-token subject binding only catches
    it when a signed ID token is present (Google plain-OAuth flows have
    none, and Microsoft is never bound), and ``oauth_login``'s TEXT
    ``(provider, external_id)`` lookup would collapse distinct malformed
    responses -- boolean ``True`` and integer ``1`` alike -- onto one
    shared stored identity.
    """
    if not isinstance(value, str):
        return None
    if not value or len(value) > MAX_ID_TOKEN_CLAIM_LENGTH:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return None
    if value.lower() in ("none", "true", "false", "null"):
        return None
    return value


def _assert_id_token_subject_binding(external_id: Any, id_token_sub: Any) -> None:
    """Bind the signed ID-token ``sub`` to the identity used for linking.

    OIDC Core 1.0 section 5.3.2 requires the ``sub`` returned by the UserInfo
    endpoint to match the ``sub`` in the ID token.  The ID token is the only
    signature-verified assertion of the subject; the UserInfo payload is
    fetched with a bearer token and can diverge (token substitution or an
    IdP/userinfo misconfiguration).  When a validated ID token is present the
    external identity that drives ``oauth_login`` MUST be that same subject.

    ``id_token_sub is None`` means a plain-OAuth flow with no ID token, where
    there is nothing to bind against and the check is skipped.
    """
    if id_token_sub is None:
        return
    if not isinstance(external_id, str) or not hmac_module.compare_digest(
        external_id, id_token_sub
    ):
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "id_token subject mismatch"}},
        )


def _oauth_state_cookie_max_age(oauth_config: Any) -> int:
    """Bounded Max-Age for the OAuth state-binding cookie.

    Mirrors the state TTL the manager actually mints with: the same
    ``state_ttl_seconds`` config is range-checked there to 1..3600s
    (fail-closed to the 600s default for malformed, negative, non-finite
    or huge values), so the cookie lifetime must resolve identically.
    Re-reading it with a bare ``int(...)`` here let ``float("inf")``
    escape as an unhandled ``OverflowError`` (not caught below) and a
    huge finite TTL mint an effectively-permanent state cookie long
    after the state itself expired. The pre-existing 60s floor is kept.
    """
    raw = (
        oauth_config.get("state_ttl_seconds", 600)
        if isinstance(oauth_config, dict)
        else 600
    )
    ttl = OAuthStateManager._config_int_in_range(raw, 600, 1, 3600)
    return max(60, ttl)


def _oauth_cookie_params(max_age: int) -> dict:
    from src.api.config import get_api_config

    try:
        api_prefix = get_api_config().api_prefix.rstrip("/") or "/api/v1"
    except Exception:
        api_prefix = "/api/v1"
    return {
        "max_age": max_age,
        "httponly": True,
        "secure": session_cookie_secure(),
        "samesite": "lax",
        # Covers both /auth/oauth/{provider}/login and .../callback.
        "path": f"{api_prefix}/auth/oauth",
    }


def _clear_oauth_state_cookie(response: Response) -> None:
    """Clear the state-binding cookie, mirroring its issuance attributes.

    The state cookie is issued with ``HttpOnly``, ``Secure``, ``SameSite=Lax``
    and an OAuth-scoped ``Path``.  A deletion ``Set-Cookie`` must carry the
    exact same protection attributes: a clear that omits ``Secure`` can fail
    to remove a Secure-only cookie in browsers that keep secure and non-secure
    variants of the same name in distinct cookie stores, and emitting an
    auth-cookie ``Set-Cookie`` without the credential protections is itself a
    fail-open hygiene bug.  Max-Age=0 is supplied by ``delete_cookie``.
    """
    params = _oauth_cookie_params(60)
    response.delete_cookie(
        OAUTH_STATE_COOKIE,
        path=params["path"],
        httponly=params["httponly"],
        secure=params["secure"],
        samesite=params["samesite"],
    )


def _oauth_state_cookie_clear_headers() -> dict:
    """Headers that clear the state-binding cookie on a failed callback."""
    clear = Response()
    _clear_oauth_state_cookie(clear)
    return {"set-cookie": clear.headers["set-cookie"]}


@router.get(
    "/oauth/{provider}/login",
    response_model=OAuthLoginResponse,
    summary="Initiate OAuth login",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request"},
        404: {"model": ErrorResponse, "description": "Unsupported OAuth provider"},
        429: {"model": ErrorResponse, "description": "Too many pending OAuth requests"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def oauth_login_init(
    request: Request,
    response: Response,
    provider: str,
    redirect_uri: str,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
    code_verifier: Optional[str] = None,
) -> OAuthLoginResponse:
    if provider not in OAUTH_PROVIDERS:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "code": 404,
                    "message": f"Unsupported OAuth provider: {provider}",
                }
            },
        )

    # Read the OAuth config once per request and thread it through the
    # allow-list check and the remaining settings below.
    oauth_config = config_util.get("oauth", {}) if config_util else {}
    if not isinstance(oauth_config, dict):
        oauth_config = {}

    if not _redirect_uri_is_allowed(provider, redirect_uri, oauth_config):
        from utils import (
            logger as _oauth_logger,
        )  # local alias to keep import surface small

        _oauth_logger.warning(
            f"OAuth login rejected: "
            f"redirect_uri={_log_safe_redirect_uri(redirect_uri)!r} "
            f"not on the allow-list for provider {provider}"
        )
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "redirect_uri is not on the allow-list for this provider",
                }
            },
        )

    provider_config = oauth_config.get(provider, {})

    client_id = provider_config.get("client_id")
    if not client_id:
        logger.error(f"OAuth client_id not configured for {provider}")
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": f"OAuth not configured for {provider}",
                }
            },
        )

    provider_info = OAUTH_PROVIDERS[provider]
    # SECURITY: prefer the trusted-proxy-aware ``get_client_ip()``
    # helper so X-Forwarded-For is honoured only for trusted peers
    # and never spoofable from the open internet. Fall back to
    # ``request.client.host`` only when the helper is unavailable.
    if _oauth_get_client_ip is not None:
        ip_address = _oauth_get_client_ip(request)
    else:
        ip_address = request.client.host if request.client else None

    # RFC 7636: the code_verifier is a client secret and MUST only be sent
    # at the token-exchange (callback) step. Reject it unconditionally at init.
    if code_verifier is not None and str(code_verifier).strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "code_verifier must not be provided at the OAuth login/init step; keep the verifier secret until the callback",
                }
            },
        )

    pkce_enabled = oauth_config.get("pkce_enabled", True) and provider_info.get(
        "supports_pkce", False
    )

    pkce_challenge = None
    if pkce_enabled:
        # SECURITY: the public client (SPA) must generate its own PKCE pair —
        # the verifier is a secret only the browser should ever hold, so the
        # server accepts only the S256 challenge and never mints verifiers.
        client_challenge = (code_challenge or "").strip()
        if code_challenge_method not in (None, "S256"):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "Only the S256 code_challenge_method is supported",
                    }
                },
            )
        if not client_challenge:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "code_challenge is required for PKCE OAuth flows",
                    }
                },
            )
        if not _PKCE_CHALLENGE_RE.fullmatch(client_challenge):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {"code": 400, "message": "Invalid code_challenge format"}
                },
            )
        pkce_challenge = client_challenge

    state_cookie_required = True
    try:
        state_cookie_required = bool(oauth_config.get("state_cookie_required", True))
    except Exception as config_error:
        # Secure default already applied above; record the config problem.
        logger.debug(f"oauth state-cookie config unreadable: {config_error}")

    include_nonce = provider_info.get("supports_nonce", False)
    issue_state_cookie = state_cookie_required
    oauth_state = create_oauth_state(
        provider=provider,
        redirect_uri=redirect_uri,
        include_nonce=include_nonce,
        pkce_challenge=pkce_challenge,
        ip_address=ip_address,
        cookie_issued=issue_state_cookie,
    )

    if not oauth_state:
        logger.warning(f"Failed to create OAuth state for {provider} from {ip_address}")
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": "Too many pending OAuth requests. Please try again later.",
                }
            },
        )

    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(provider_info["scopes"]),
        "state": oauth_state.state_token,
    }

    if pkce_enabled and pkce_challenge:
        params["code_challenge"] = pkce_challenge
        params["code_challenge_method"] = "S256"

    if include_nonce and oauth_state.nonce_value:
        params["nonce"] = oauth_state.nonce_value

    if provider == "google":
        params["access_type"] = "offline"
        params["prompt"] = "select_account"

    query_string = urlencode(params)
    auth_url = f"{provider_info['auth_url']}?{query_string}"

    logger.info(f"OAuth login initiated for {provider} from {ip_address}")

    response_model = OAuthLoginResponse(
        url=auth_url,
        auth_url=auth_url,
        state=oauth_state.state_token or "",
    )

    # Bind the state token to this browser via a short-lived HttpOnly cookie
    # scoped to the OAuth endpoints; the callback requires it to match.
    if issue_state_cookie and oauth_state.state_token:
        params_cookie = _oauth_cookie_params(
            max_age=_oauth_state_cookie_max_age(oauth_config)
        )
        response.set_cookie(
            OAUTH_STATE_COOKIE, oauth_state.state_token, **params_cookie
        )

    return response_model


@router.post(
    "/oauth/{provider}/callback",
    response_model=LoginResponse,
    summary="OAuth callback",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request"},
        401: {"model": ErrorResponse, "description": "Authentication failed"},
        404: {"model": ErrorResponse, "description": "Unsupported OAuth provider"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def oauth_callback(
    request: Request,
    response: Response,
    provider: str,
    callback_data: OAuthCallbackRequest,
) -> LoginResponse:
    if provider not in OAUTH_PROVIDERS:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "code": 404,
                    "message": f"Unsupported OAuth provider: {provider}",
                }
            },
        )

    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module unavailable"}},
        )

    # Reject oversized callback fields before any of them are forwarded to
    # the provider's token endpoint, hashed for PKCE or used for lookup.
    try:
        _bounded_oauth_field(callback_data.code, "code", MAX_OAUTH_CODE_LENGTH)
        _bounded_oauth_field(callback_data.state, "state", MAX_OAUTH_STATE_LENGTH)
        if callback_data.code_verifier is not None:
            verifier = _bounded_oauth_field(
                callback_data.code_verifier, "code_verifier", MAX_OAUTH_VERIFIER_LENGTH
            )
            # Fail with a clean 400 rather than letting a non-ASCII/control
            # verifier reach ``verify_pkce``'s ASCII-only hashing and surface
            # as an unhandled 500. This also rejects the leading/trailing
            # whitespace that a confused client might otherwise smuggle in.
            if not _PKCE_VERIFIER_CHARS_RE.fullmatch(verifier):
                raise ValueError("code_verifier has an invalid format")
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        ) from exc

    # Read the request-invariant OAuth config once per callback and thread
    # the snapshot through the allow-list check, PKCE settings, client
    # credentials and ID-token claim validation below.
    oauth_config = config_util.get("oauth", {}) if config_util else {}
    if not isinstance(oauth_config, dict):
        oauth_config = {}

    if not _redirect_uri_is_allowed(provider, callback_data.redirect_uri, oauth_config):
        logger.warning(
            f"OAuth callback rejected: "
            f"redirect_uri={_log_safe_redirect_uri(callback_data.redirect_uri)!r} "
            f"not on the allow-list for provider {provider}"
        )
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "redirect_uri is not on the allow-list for this provider",
                }
            },
        )

    valid, state_record, error_msg = verify_oauth_state(
        state_token=callback_data.state,
        provider=provider,
        redirect_uri=callback_data.redirect_uri,
    )

    if not valid:
        logger.warning(f"OAuth state verification failed for {provider}: {error_msg}")
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": _OAUTH_STATE_FAILURE_MESSAGE,
                }
            },
            headers=_oauth_state_cookie_clear_headers(),
        )

    # Login-CSRF defense (enforced): when this flow started in a browser it
    # carries a state-binding HttpOnly cookie that MUST match. A mismatching
    # or missing cookie means some other party supplied the state value.
    if state_record and state_record.cookie_issued:
        state_cookie = request.cookies.get(OAUTH_STATE_COOKIE)
        # SECURITY: compare UTF-8 encodings -- hmac.compare_digest raises
        # TypeError on non-ASCII str inputs (Cookie headers decode as
        # latin-1), which would turn a malformed client cookie into a 500.
        # A 500 is distinguishable from the uniform rejection for an unknown
        # state, so it would re-open the state-token existence oracle this
        # gate is meant to close. Encode both sides and fail closed on any
        # non-string cookie value instead.
        cookie_matches = (
            isinstance(state_cookie, str)
            and bool(state_cookie)
            and hmac_module.compare_digest(
                state_cookie.encode("utf-8"),
                (callback_data.state or "").encode("utf-8"),
            )
        )
        if not cookie_matches:
            logger.warning(
                f"OAuth callback rejected for {provider}: state cookie "
                f"{'mismatch' if state_cookie else 'missing'}"
            )
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        # Reaching this branch already proves the state token
                        # exists, so a distinct message would be an oracle too.
                        "message": _OAUTH_STATE_FAILURE_MESSAGE,
                    }
                },
                headers=_oauth_state_cookie_clear_headers(),
            )

    if state_record and state_record.pkce_challenge:
        if not callback_data.code_verifier:
            logger.warning(
                f"OAuth PKCE verification failed for {provider}: missing code_verifier"
            )
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {"code": 400, "message": "PKCE code_verifier required"}
                },
            )
        pkce_config = oauth_config.get("pkce", {})
        if not verify_pkce(
            callback_data.code_verifier, state_record.pkce_challenge, config=pkce_config
        ):
            logger.warning(
                f"OAuth PKCE verification failed for {provider}: invalid code_verifier"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "PKCE verification failed"}},
            )

    provider_config = oauth_config.get(provider, {})
    client_id = provider_config.get("client_id")
    client_secret = provider_config.get("client_secret")

    if not client_id or not client_secret:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": f"OAuth not configured for {provider}",
                }
            },
        )

    provider_info = OAUTH_PROVIDERS[provider]
    token_url = require_https_url(provider_info["token_url"], "OAuth token URL")

    # Discarding cookie jar: this one client posts to the provider's token
    # host, then GETs the userinfo host carrying the Bearer access token.
    # Those are different hosts under one parent domain for some providers
    # (github.com -> api.github.com, oauth2.googleapis.com ->
    # www.googleapis.com), so a Domain-scoped Set-Cookie planted by the
    # token response would otherwise replay to the userinfo request below
    # every header gate. The token exchange is a one-shot machine POST,
    # never a browser session.
    async with httpx.AsyncClient(cookies=DiscardingCookieJar()) as client:
        token_data = {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": callback_data.code,
            "grant_type": "authorization_code",
            "redirect_uri": callback_data.redirect_uri,
        }

        if callback_data.code_verifier and state_record and state_record.pkce_challenge:
            token_data["code_verifier"] = callback_data.code_verifier

        headers = {"Accept": "application/json"}

        try:
            token_resp = await client.post(token_url, data=token_data, headers=headers)
            token_resp.raise_for_status()
            token_result = token_resp.json()
            access_token = token_result.get("access_token")
            if not access_token:
                # Never log the raw token response: it can carry id/refresh
                # tokens, PII or provider-internal detail even when the
                # access_token itself is absent. Keys + OAuth error only.
                logger.error(
                    f"Failed to get access token from {provider}: "
                    f"{_safe_token_result_summary(token_result)}"
                )
                raise HTTPException(
                    status_code=401,
                    detail={
                        "error": {"code": 401, "message": "Failed to get access token"}
                    },
                )

        except httpx.HTTPStatusError as e:
            # The upstream error body is untrusted and may echo credentials or
            # PII. Log only the HTTP status and the enumerated OAuth error code.
            logger.error(
                f"Token exchange failed with {provider}: "
                f"{_safe_upstream_error_summary(e.response)}"
            )
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": "Token exchange failed"}},
            )
        except Exception as e:
            logger.error(f"Error during token exchange with {provider}: {e}")
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": "Token exchange failed"}},
            )

        # M6: the nonce we sent to the IdP must be checked against the ID
        # token it returns, otherwise the nonce is decoration with no
        # consumer. OIDC binds the nonce to the authorization session, so a
        # stolen/misrouted authorization code can no longer be exchanged into
        # a session minted for a different browser. The raw nonce is never
        # persisted — only its SHA-256 hash rides with the state record — so
        # the claim is re-hashed and compared in constant time via
        # verify_oauth_nonce. The state was already atomically consumed
        # (single-use UPDATE ... WHERE used = 0) by verify_oauth_state above,
        # so a failed nonce leaves no replayable state behind. Fail closed:
        # a nonce-bound flow without a matching id_token nonce is rejected.
        # Placed OUTSIDE the token exchange try/except so an HTTPException is
        # not remapped to a generic token-exchange failure.
        id_token = token_result.get("id_token")
        # Authoritative, signature-verified subject from a validated ID token.
        # Populated after _validate_id_token_claims below; None for plain OAuth.
        id_token_sub = None
        stored_nonce_hash = getattr(state_record, "nonce", None)
        legacy_nonce_raw = getattr(state_record, "nonce_value", None)
        if stored_nonce_hash or legacy_nonce_raw:
            if not id_token or not isinstance(id_token, str):
                logger.warning(
                    f"OAuth nonce check failed for {provider}: "
                    f"nonce-bound flow returned no id_token"
                )
                raise HTTPException(
                    status_code=401,
                    detail={
                        "error": {
                            "code": 401,
                            "message": "OAuth nonce mismatch",
                        }
                    },
                )
            header, claims = _decode_id_token_for_request(id_token)
            presented_nonce = claims.get("nonce")
            if stored_nonce_hash:
                nonce_ok = verify_oauth_nonce(stored_nonce_hash, presented_nonce)
            else:
                # Fallback for creation-time records carrying the raw value
                # (e.g. unit tests): constant-time direct comparison.
                nonce_ok = bool(
                    isinstance(presented_nonce, str)
                    and isinstance(legacy_nonce_raw, str)
                    and _secrets.compare_digest(presented_nonce, legacy_nonce_raw)
                )
            if not nonce_ok:
                logger.warning(
                    f"OAuth nonce mismatch for {provider} from "
                    f"{getattr(request, 'client', None)}"
                )
                raise HTTPException(
                    status_code=401,
                    detail={"error": {"code": 401, "message": "OAuth nonce mismatch"}},
                )

        # Bound every remaining claim AFTER the nonce gate. This ordering lets
        # nonce-bound tests and callers distinguish a nonce failure from a
        # malformed/unsafe token, while still verifying the pinned signature
        # and rejecting alg confusion, wrong audience/issuer and unbounded or
        # expired time claims before login.
        if id_token:
            header, claims = _decode_id_token_for_request(id_token)
            await _validate_id_token_claims_off_loop(
                header, claims, provider, client_id, id_token, oauth_config
            )
            # The subject carried by the signed ID token is now trusted; bind
            # the userinfo-derived external id to it below.
            id_token_sub = claims.get("sub")

        user_info_headers = {"Authorization": f"Bearer {access_token}"}
        try:
            user_info_resp = await client.get(
                provider_info["user_info_url"], headers=user_info_headers
            )
            user_info_resp.raise_for_status()
            user_info = user_info_resp.json()
        except Exception as e:
            logger.error(f"Error fetching user info from {provider}: {e}")
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": "Failed to fetch user info"}},
            )

        external_id = None
        email = None
        username_hint = None
        # Set True only in the provider branches below once that provider's
        # ownership signal (email_verified / verified / confirmed_at / OIDC)
        # has actually been checked. Passed to oauth_login so the link boundary
        # fails closed on an unverified or unknown assertion.
        email_verified = False

        if provider == "google":
            # SECURITY: same guard class as GitHub/GitLab -- Google's
            # ``sub`` is an opaque string, so a malformed non-string value
            # (``True``, ``123``, a list/dict) is truthy, passes the
            # missing-identity gate, and reaches ``oauth_login`` whenever
            # no signed ID token is present to bind against. Accept only a
            # bounded opaque string; anything else stays ``None`` and the
            # fail-closed check below rejects the login.
            external_id = _normalized_opaque_string_external_id(user_info.get("sub"))
            if not user_info.get("email_verified"):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Google account email must be verified",
                        }
                    },
                )
            email = user_info.get("email")
            username_hint = user_info.get("name")
            email_verified = True  # Google email_verified checked above
        elif provider == "github":
            # SECURITY: never ``str(user_info.get("id"))`` unguarded -- a
            # missing/None id becomes the literal "None", a truthy external
            # identity shared by every such response, so ``oauth_login``'s
            # (provider, external_id) lookup would link distinct GitHub
            # accounts to the first account created under "None". GitHub
            # user ids are positive integers; accept only that shape (or a
            # decimal string of one) and leave ``external_id`` as None
            # otherwise, so the fail-closed check below rejects the login.
            external_id = _normalized_positive_int_external_id(user_info.get("id"))
            email = user_info.get("email") if user_info.get("verified") else None
            username_hint = user_info.get("login")
            if not email:
                try:
                    emails_resp = await client.get(
                        "https://api.github.com/user/emails", headers=user_info_headers
                    )
                    if emails_resp.status_code == 200:
                        emails = emails_resp.json()
                        primary_email = next(
                            (
                                e["email"]
                                for e in emails
                                if e.get("primary") and e.get("verified")
                            ),
                            None,
                        )
                        email = primary_email or next(
                            (e["email"] for e in emails if e.get("verified")),
                            None,
                        )
                except Exception as email_error:
                    logger.debug(f"oauth provider email lookup failed: {email_error}")
            if not email:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "GitHub account must expose a verified email",
                        }
                    },
                )
            email_verified = True  # profile flag or verified primary/email above
        elif provider == "gitlab":
            # SECURITY: link by verified email only. GitLab signals email
            # verification through its OIDC userinfo endpoint (the ``openid``
            # scope is requested during authorization); fall back to the REST
            # /user endpoint where ``confirmed_at`` marks a confirmed address.
            try:
                oidc_resp = await client.get(
                    "https://gitlab.com/oauth/userinfo", headers=user_info_headers
                )
                if oidc_resp.status_code == 200:
                    oidc_info = oidc_resp.json()
                    # SECURITY: same guard as GitHub -- GitLab's OIDC
                    # ``sub`` is the string form of its positive-integer
                    # user id, so ``str(sub)`` on a malformed value would
                    # manufacture shared identities ("None", "True", ...)
                    # linking distinct accounts together. Leave
                    # ``external_id`` as None for any non-positive-integer
                    # shape; the REST fallback below (same bearer token,
                    # same user) or the fail-closed gate then decides.
                    external_id = _normalized_positive_int_external_id(
                        oidc_info.get("sub")
                    )
                    username_hint = oidc_info.get("nickname") or oidc_info.get("name")
                    if oidc_info.get("email_verified") and oidc_info.get("email"):
                        email = oidc_info["email"]
            except Exception as e:
                logger.warning(f"Failed to verify GitLab email via OIDC userinfo: {e}")

            if not external_id:
                # SECURITY: ``str(user_info["id"])`` unguarded manufactures
                # shared identities from malformed ids ("None" for the
                # string "None", "True" for boolean True, "-7"/"1.5" for
                # negative/float values) that pass the missing-identity
                # gate and link distinct GitLab accounts to the first
                # local account created under them. Accept only a
                # positive-integer id (or decimal string of one); the
                # username/email-from-REST assignments stay gated on a
                # valid fallback id being supplied, as before.
                rest_external_id = _normalized_positive_int_external_id(
                    user_info.get("id")
                )
                if rest_external_id is not None:
                    external_id = rest_external_id
                    username_hint = username_hint or user_info.get("username")
                    if (
                        not email
                        and user_info.get("email")
                        and user_info.get("confirmed_at")
                    ):
                        email = user_info["email"]

            if not email:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "GitLab account must have a verified email",
                        }
                    },
                )
            email_verified = True  # OIDC email_verified or confirmed_at above
        elif provider == "microsoft":
            # SECURITY: same guard class as GitHub/GitLab -- Microsoft
            # Graph's ``id`` is an opaque string and this branch is never
            # ID-token-subject-bound, so a malformed non-string value
            # (``True``, ``123``, a list/dict) is truthy, passes the
            # missing-identity gate, and reaches ``oauth_login``, whose
            # TEXT lookup collapses distinct malformed responses onto one
            # shared stored identity. Accept only a bounded opaque
            # string; anything else stays ``None`` and fails closed below.
            external_id = _normalized_opaque_string_external_id(user_info.get("id"))
            username_hint = user_info.get("displayName")
            # SECURITY: Microsoft's /me endpoint returns mail/userPrincipalName
            # without any verification signal. Because oauth_login silently
            # links external identities to existing local accounts by verified
            # email, an attacker-controlled tenant could set a UPN equal to a
            # victim's address and take over their account. Require Microsoft's
            # OIDC email_verified claim before accepting the address.
            raw_email = user_info.get("mail") or user_info.get("userPrincipalName")
            if raw_email:
                try:
                    oidc_resp = await client.get(
                        "https://graph.microsoft.com/oidc/userinfo",
                        headers=user_info_headers,
                    )
                    email_verified = False
                    if oidc_resp.status_code == 200:
                        oidc_info = oidc_resp.json()
                        email_verified = bool(oidc_info.get("email_verified"))
                        if (
                            oidc_info.get("email")
                            and oidc_info["email"].lower() == raw_email.lower()
                            and email_verified
                        ):
                            email = raw_email
                    if not email:
                        logger.warning(
                            "Microsoft OAuth login presented unverified email; "
                            "refusing to link by address"
                        )
                except Exception as e:
                    logger.warning(f"Failed to verify Microsoft email claim: {e}")
            # Only an address actually accepted above counts as verified; never
            # let an inner OIDC flag alone mark a rejected/mismatched address.
            email_verified = email is not None

        # OIDC Core 1.0 section 5.3.2: for providers that identify the user by
        # an OIDC ``sub`` claim, the UserInfo-derived external id MUST equal the
        # subject in the signature-verified ID token.  A mismatch means the
        # access token / UserInfo response does not describe the person the ID
        # token authenticated (token substitution), so never link the login.
        # Kept OUTSIDE the provider try/except blocks so a refusal cannot be
        # swallowed and logged as a benign verification warning.  Plain OAuth
        # (no ID token) and oid-identified providers (Microsoft) are unaffected.
        if provider in ("google", "gitlab"):
            _assert_id_token_subject_binding(external_id, id_token_sub)

        if not external_id:
            logger.error(f"Could not identify user from {provider} response")
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": "Could not identify user"}},
            )

        # SECURITY: pull the IP through the hardened helper rather than
        # ``request.client.host`` so X-Forwarded-For spoofing attempts
        # outside the trusted-proxy perimeter cannot hijack audit logs.
        if _oauth_get_client_ip is not None:
            ip_address = _oauth_get_client_ip(request)
        else:
            ip_address = request.client.host if request.client else None
        user_agent = request.headers.get("User-Agent")

        try:
            result = auth.oauth_login(
                provider=provider,
                external_id=external_id,
                email=email,
                username_hint=username_hint,
                ip_address=ip_address,
                user_agent=user_agent,
                email_verified=email_verified,
            )
        except Exception as e:
            logger.error(f"OAuth login failed for {provider}:{external_id}: {e}")
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": "Authentication required"}},
            )

        if result.status == AuthStatus.FAILED:
            # Keep the detailed reason for operators, never for the caller. The
            # provider-supplied external id is masked before it reaches a log
            # sink; neither it nor the reason influences the public response.
            logger.warning(
                "OAuth login refused for provider %s account %s: %s",
                provider,
                logger.mask_string(str(external_id)),
                str(result.message),
            )
            raise HTTPException(
                status_code=401,
                detail={
                    "error": {"code": 401, "message": _OAUTH_LOGIN_FAILURE_MESSAGE}
                },
            )

        if result.status == AuthStatus.TWO_FACTOR_REQUIRED:
            return LoginResponse(
                # Enum-safe wire value (see login.py C1 hardening).
                status=AuthStatus.TWO_FACTOR_REQUIRED.value,
                token=None,
                user=None,
                challenge_token=result.challenge_token,
                methods=result.methods,
                expires_in=result.expires_in,
            )

        # Fail closed: never fall through to "success" with a null token.
        if result.status != AuthStatus.SUCCESS:
            logger.error(f"Unexpected auth status in OAuth callback: {result.status!r}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

        logger.info(f"OAuth login successful for {provider}:{external_id}")

        # Consume the state cookie and hand out the HttpOnly session cookie.
        _clear_oauth_state_cookie(response)
        # M9 (same as login): browsers receive the session ONLY via the
        # HttpOnly cookie; the body carries a marker plus the session
        # lifetime, with the raw token echoed back solely for explicit
        # non-browser opt-in (``X-Plexichat-Token-Mode: bearer``).
        # Mirror the real session expiry (trusted-device rows are longer-lived).
        max_age = session_expiry_seconds(result.session)
        if result.token:
            set_session_cookie(response, result.token, max_age=max_age)
        return LoginResponse(
            status=AuthStatus.SUCCESS.value,
            token=session_token_for_response(request, result.token),
            user=_user_to_response(result.user) if result.user else None,
            expires_in=max_age,
        )
