"""Single enforcement point for response security headers and CORS.

``security_header_policy`` holds canonical values and ``security_header_audit``
holds the de-duplication helpers. This module composes them into the policy a
stamping middleware applies to *every* HTTP response:

* weakened security headers are replaced, not merely "added if absent";
* duplicates are collapsed and the header count is bounded;
* HSTS / Permissions-Policy / the path-appropriate CSP are forced to canonical
  values so a handler cannot downgrade a browser security decision;
* credential-bearing responses (the auth surface and anything that sets a
  cookie) and file downloads are forced to ``Cache-Control: no-store``; and
* CORS response headers are removed unless the reflected origin is on the
  configured allowlist (a handler must never be able to turn an arbitrary
  ``Origin`` into an allowed cross-origin response).
"""

from __future__ import annotations

from typing import Iterable, List, Sequence

from .security_header_audit import bound_header_count, dedupe_headers
from .security_header_policy import merge_security_headers

Header = tuple[bytes, bytes]

HSTS_VALUE = b"max-age=31536000; includeSubDomains"
PERMISSIONS_POLICY_VALUE = (
    b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"
)

CSP_API = (
    b"default-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
)
CSP_MEDIA = (
    b"default-src 'none'; object-src 'none'; img-src 'self' data: blob: *; "
    b"media-src 'self' *; frame-ancestors *"
)
# Help pages are static HTML with inline styles and no scripts. They live
# under the API prefix but are not API responses, so without their own
# canonical value they fell through to the SPA fallback -- the widest script
# policy in the codebase -- which silently replaced the handler's locked-down
# ``default-src 'none'``. Keep the handler's policy as the canonical value for
# help paths: no script source at all, no navigation sinks.
CSP_HELP = (
    b"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    b"base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)
CSP_SPA = (
    b"default-src 'self'; object-src 'none'; "
    b"script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
    b"style-src 'self' 'unsafe-inline'; "
    b"img-src 'self' data: blob:; "
    b"font-src 'self' data:; "
    b"connect-src 'self' ws: wss:; "
    b"frame-ancestors 'self'; "
    b"base-uri 'self'; "
    b"form-action 'self'"
)

# Directive sources that keep a document policy restrictive: default-src may
# only be the document itself (or nothing), and a nonce/hash is the only way a
# script may be admitted besides the document's own bundles.
_CSP_SAFE_DEFAULT_SOURCES = frozenset({"'self'", "'none'"})
_CSP_SAFE_FRAME_ANCESTORS = frozenset({"'none'", "'self'"})
_CSP_SAFE_SCRIPT_SOURCES = frozenset({"'self'", "'none'", "'strict-dynamic'"})
_NONCE_OR_HASH_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def _parse_csp(value: bytes) -> dict[str, tuple[str, ...]]:
    """Parse a CSP header into lower-cased directive -> source tuple."""
    directives: dict[str, tuple[str, ...]] = {}
    for chunk in value.decode("latin-1").split(";"):
        tokens = chunk.strip().lower().split()
        if tokens:
            directives[tokens[0]] = tuple(tokens[1:])
    return directives


def _is_strict_nonce_csp(value: bytes) -> bool:
    """Whether ``value`` is a restrictive nonce/hash-based document policy.

    A per-response nonce is the only source that lets a document's inline
    bootstrap run; a static canonical policy can never reproduce it. Keeping
    such a policy is safe only when it also keeps the baseline the canonical
    values enforce: a ``default-src`` limited to the document itself, a
    ``script-src`` that admits nothing but nonces/hashes and the document's own
    bundles, and restrictive framing when ``frame-ancestors`` is present.
    Anything else (``default-src *``, ``script-src 'nonce-x' 'unsafe-inline'``,
    ``frame-ancestors *``) is just a nonce-shaped weakening and is replaced.
    """
    directives = _parse_csp(value)
    default_src = directives.get("default-src", ())
    if not default_src or not set(default_src) <= _CSP_SAFE_DEFAULT_SOURCES:
        return False
    script_src = directives.get("script-src", default_src)
    if not script_src:
        return False
    if not any(token.startswith(_NONCE_OR_HASH_PREFIXES) for token in script_src):
        return False
    if not all(
        token in _CSP_SAFE_SCRIPT_SOURCES or token.startswith(_NONCE_OR_HASH_PREFIXES)
        for token in script_src
    ):
        return False
    frame_ancestors = directives.get("frame-ancestors")
    if frame_ancestors is not None and not (
        set(frame_ancestors) <= _CSP_SAFE_FRAME_ANCESTORS
    ):
        return False
    base_uri = directives.get("base-uri")
    if base_uri is not None and not set(base_uri) <= {"'none'", "'self'"}:
        return False
    return True


def _is_html_document(headers: Iterable[Header]) -> bool:
    return any(
        name.lower() == b"content-type"
        and value.strip().lower().startswith(b"text/html")
        for name, value in headers
    )


_CORS_HEADERS = frozenset(
    {
        b"access-control-allow-origin",
        b"access-control-allow-credentials",
        b"access-control-allow-methods",
        b"access-control-allow-headers",
        b"access-control-expose-headers",
        b"access-control-max-age",
    }
)


def _replace_header(
    headers: Iterable[Header], lower_name: bytes, name: bytes, value: bytes
) -> List[Header]:
    """Replace every occurrence of ``lower_name`` with a single canonical one."""
    result: List[Header] = []
    installed = False
    for existing_name, existing_value in headers:
        if existing_name.lower() == lower_name:
            if not installed:
                result.append((name, value))
                installed = True
            continue
        result.append((existing_name, existing_value))
    if not installed:
        result.append((name, value))
    return result


# A response that carries a session token, a challenge secret or account data
# must never be retained by a browser or an intermediary cache.
NO_STORE = b"no-store"


def _is_credential_path(path: str, prefix: str) -> bool:
    """Whether ``path`` is on the authentication surface.

    ``<prefix>/auth`` and everything below it mints or rotates session
    tokens, 2FA/passkey challenges, password-reset links and device/session
    listings. The prefix is compared with a separator so a look-alike such as
    ``/api/v1/authorization`` is not swept in.
    """
    auth_prefix = f"{prefix}/auth"
    return path == auth_prefix or path.startswith(f"{auth_prefix}/")


def _is_attachment_download(headers: Iterable[Header]) -> bool:
    """Whether the response hands the caller a file to save.

    ``Content-Disposition: attachment`` marks every download surface on this
    API: message transcripts, artifact exports, DSAR archives, admin audit and
    telemetry dumps, and attachment downloads. Their bodies are the private
    content itself, so they must not be retained by a browser or intermediary
    cache after the response -- a shared machine or a later session would
    otherwise replay the file from cache.
    """
    return any(
        name.lower() == b"content-disposition"
        and value.strip().lower().startswith(b"attachment")
        for name, value in headers
    )


def _enforce_cache_policy(
    headers: Iterable[Header], *, path: str, prefix: str
) -> List[Header]:
    """Force credential-bearing and file-download responses to ``no-store``.

    Three independent triggers, because each alone misses real responses: the
    auth surface (whose bodies carry tokens and account data even when no
    cookie is set), any response that sets or clears a cookie (admin login
    lives outside ``/auth``), and any attachment download (private content
    streamed out as a file). A handler-supplied ``public``/``max-age`` value is
    replaced: RFC 9111 would otherwise let a shared cache retain the response,
    and even ``private`` leaves it in the browser cache past the point where
    the secret is useful.
    """
    entries = list(headers)
    if (
        not _is_credential_path(path, prefix)
        and not _is_attachment_download(entries)
        and not any(name.lower() == b"set-cookie" for name, _ in entries)
    ):
        return entries
    return _replace_header(entries, b"cache-control", b"Cache-Control", NO_STORE)


def _enforce_cors(
    headers: Iterable[Header],
    cors_origins: Sequence[str],
    allow_credentials: bool,
) -> List[Header]:
    """Drop CORS headers whose origin was not explicitly allowlisted."""
    entries = list(headers)
    allowed = {
        origin.rstrip("/")
        for origin in cors_origins
        if isinstance(origin, str) and origin and origin != "*"
    }
    wildcard_without_credentials = "*" in cors_origins and not allow_credentials

    origins = [
        value.strip()
        for name, value in entries
        if name.lower() == b"access-control-allow-origin"
    ]

    # ``allow_credentials`` is a browser security decision, not a hint. A
    # handler that emits ``Access-Control-Allow-Credentials: true`` while the
    # operator disabled credentialed CORS must not be able to re-enable it --
    # the middleware is the last word on every CORS response header.
    credentialed = any(
        name.lower() == b"access-control-allow-credentials"
        and value.strip().lower() == b"true"
        for name, value in entries
    )

    valid = bool(origins)
    for origin in origins:
        text = origin.decode("latin-1")
        if text in allowed:
            continue
        # A wildcard is only safe when no credentials are attached; otherwise
        # any site could make authenticated cross-origin requests. An upstream
        # handler that adds ACAC alongside a reflected origin must never turn
        # a wildcard/no-credentials policy into credentialed access.
        if wildcard_without_credentials and not credentialed:
            continue
        valid = False

    if not allow_credentials:
        # Strip credential grants unconditionally; an allowed origin is not a
        # licence to ignore the configured credential policy.
        entries = [
            (name, value)
            for name, value in entries
            if name.lower() != b"access-control-allow-credentials"
        ]

    if valid:
        return entries
    return [
        (name, value) for name, value in entries if name.lower() not in _CORS_HEADERS
    ]


def enforce_response_policy(
    headers: Iterable[Header],
    *,
    path: str,
    api_prefix: str,
    cors_origins: Sequence[str] = (),
    cors_allow_credentials: bool = True,
) -> List[Header]:
    """Return the final header list for a response on ``path``."""
    prefix = (api_prefix or "/api/v1").rstrip("/") or "/api/v1"
    is_media = path.startswith(f"{prefix}/media/")
    is_help = path.startswith(f"{prefix}/help/")
    is_api = path.startswith(f"{prefix}/") and not is_media and not is_help

    result = dedupe_headers(headers)
    # Media is deliberately embeddable; every other path gets a frame header.
    result = merge_security_headers(result, include_frame=not is_media)

    if is_media:
        csp = CSP_MEDIA
    elif is_help:
        csp = CSP_HELP
    elif is_api:
        csp = CSP_API
    else:
        csp = CSP_SPA
    # The canonical values above are static, so they can never carry the
    # per-response nonce a document's inline bootstrap needs. Replacing a
    # strict nonce/hash policy with one of them silently disables every
    # nonce'd script and style -- the admin UI HTML sits under the API prefix
    # and would otherwise be served ``default-src 'none'``, which blocks its
    # whole interface. The replacement exists to stop handlers *weakening* a
    # browser decision, so a policy that keeps the restrictive baseline is
    # retained instead of being downgraded.
    existing_csp = next(
        (value for name, value in result if name.lower() == b"content-security-policy"),
        None,
    )
    if not (
        existing_csp is not None
        and _is_html_document(result)
        and _is_strict_nonce_csp(existing_csp)
    ):
        result = _replace_header(
            result, b"content-security-policy", b"Content-Security-Policy", csp
        )
    result = _replace_header(
        result, b"strict-transport-security", b"Strict-Transport-Security", HSTS_VALUE
    )
    result = _replace_header(
        result, b"permissions-policy", b"Permissions-Policy", PERMISSIONS_POLICY_VALUE
    )
    result = _enforce_cache_policy(result, path=path, prefix=prefix)
    result = _enforce_cors(result, cors_origins, cors_allow_credentials)
    return bound_header_count(result)


__all__ = [
    "CSP_API",
    "CSP_HELP",
    "CSP_MEDIA",
    "CSP_SPA",
    "HSTS_VALUE",
    "PERMISSIONS_POLICY_VALUE",
    "enforce_response_policy",
]
