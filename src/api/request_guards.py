"""Request-boundary guards for uploads, raw bodies and state-changing reads.

``UploadFile.read()`` with no argument materialises the whole part into memory,
and ``request.body()`` does the same for an arbitrary payload, so an endpoint's
real limit was whatever the reverse proxy happened to allow. These helpers put
the limit at the endpoint: the declared size is checked first, then the read is
capped so a lying ``Content-Length`` cannot force the allocation either.

:func:`cross_site_state_change_blocked` is the companion guard for GET
handlers that write. It binds the browser's fetch-metadata hint to the same
exact Origin/Referer allowlist the cookie-CSRF gate uses instead of trusting
``Sec-Fetch-Site`` alone.
"""

from __future__ import annotations

from typing import Any, cast

from fastapi import HTTPException, Request, UploadFile

MAX_AVATAR_UPLOAD = 10 * 1024 * 1024
MAX_EMOJI_UPLOAD = 5 * 1024 * 1024
MAX_SOUND_UPLOAD = 10 * 1024 * 1024
MAX_VOICE_UPLOAD = 25 * 1024 * 1024

#: Federated peers send signed JSON envelopes; nothing legitimate is near 1 MiB.
MAX_FEDERATION_BODY = 1024 * 1024

#: Default for a handler's ``request: Request`` parameter.
#:
#: FastAPI only injects the request when the parameter is annotated exactly
#: ``Request``, so the parameter cannot be ``Optional[Request]``. Handlers that
#: are also called directly (in tests and from other handlers) still need a
#: default. This is that default: a typed ``None``, so the annotation stays
#: ``Request`` for FastAPI and for any caller the value is the same ``None`` the
#: previous ``request: Request = None`` default produced.
MISSING_REQUEST: Request = cast(Request, None)


def _too_large(limit: int) -> HTTPException:
    return HTTPException(
        status_code=413,
        detail={"error": {"code": 413, "message": f"Payload exceeds {limit} bytes"}},
    )


async def read_upload_capped(file: UploadFile, limit: int) -> bytes:
    """Read an upload, refusing anything larger than ``limit`` bytes."""
    declared = getattr(file, "size", None)
    if declared is not None and declared > limit:
        raise _too_large(limit)
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise _too_large(limit)
    return data


async def read_body_capped(request: Any, limit: int) -> bytes:
    """Read a raw request body, refusing anything larger than ``limit``.

    ``request.body()`` takes no size argument: it buffers every chunk the ASGI
    server delivers before returning, so checking ``len(body)`` afterwards is
    too late to protect memory. A request with no trustworthy
    ``Content-Length`` (chunked transfer encoding, or a lying header) could
    therefore make an endpoint allocate far beyond its own, much smaller cap.

    Consume ``request.stream()`` incrementally instead and fail the instant the
    running byte count would cross ``limit``. The result is cached in
    ``request._body`` exactly as ``Request.body()`` does, so a dependency that
    caps the body and a route that later calls ``request.json()`` see the same
    bytes without re-consuming the stream.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            length = int(declared)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid Content-Length"}},
            ) from exc
        if length < 0:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid Content-Length"}},
            )
        if length > limit:
            raise _too_large(limit)

    # A body already buffered by ``body()`` or middleware is in ``_body``; it
    # cannot be un-read, but the endpoint cap still applies to those bytes.
    cached = getattr(request, "_body", None)
    if cached is not None:
        if len(cached) > limit:
            raise _too_large(limit)
        return cached

    stream = getattr(request, "stream", None)
    if stream is None:
        # Minimal request doubles expose only ``body()``. Keep the post-read
        # cap as a fallback; real Starlette requests take the bounded path.
        body = await request.body()
        if len(body) > limit:
            raise _too_large(limit)
        return body

    chunks: list[bytes] = []
    total = 0
    async for chunk in stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > limit:
            raise _too_large(limit)
        chunks.append(chunk)
    body = b"".join(chunks)
    try:
        object.__setattr__(request, "_body", body)
    except (AttributeError, TypeError):  # pragma: no cover - exotic doubles
        pass
    return body


def cross_site_state_change_blocked(request: Any) -> bool:
    """Reject a cross-site GET that performs a state change.

    Some GET handlers write (create the caller's notes channel, mark a DSAR
    export downloaded, mint a voice media token). The session cookie is
    ``SameSite=Lax``, so a top-level cross-site navigation still carries it,
    and the cookie-CSRF gate in ``AuthenticationMiddleware`` treats GET as a
    safe read. ``Sec-Fetch-Site`` closes the navigation path in modern
    browsers, but it is a deny-only hint: it is absent on older
    browsers/WebViews and may be stripped by an intermediary, and
    ``same-site`` admits any sibling subdomain -- a boundary the auth
    middleware explicitly does not trust (see its marker/Origin gate).
    A claimed ``same-origin``/``same-site`` value is therefore never proof of
    origin: whenever an ``Origin``/``Referer`` is presented it must match the
    same exact CORS allowlist that gate uses. Requests carrying neither
    header (non-browser clients) keep the fetch-metadata-only contract.

    Duplicated ``Sec-Fetch-Site`` values are ambiguous and fail closed, as
    they do in the auth middleware.
    """
    if request is None:
        return False
    headers = getattr(request, "headers", None)
    if headers is None:
        return False
    try:
        getlist = getattr(headers, "getlist", None)
        if getlist is not None:
            fetch_sites = list(getlist("Sec-Fetch-Site"))
        else:
            # Plain mappings (unit-test doubles) are case-sensitive: honour
            # both the canonical and the lower-cased spelling.
            value = headers.get("Sec-Fetch-Site")
            if value is None:
                value = headers.get("sec-fetch-site")
            fetch_sites = [value] if value else []
    except Exception:
        # A guard that cannot read its inputs must not wave the request
        # through (mirrors the WebSocket handshake's fail-closed parsing).
        return True
    if len(fetch_sites) > 1:
        return True
    if fetch_sites:
        value = fetch_sites[0]
        if isinstance(value, str) and value.strip().lower() == "cross-site":
            return True
    # A presented Origin/Referer outside the allowlist is cross-origin no
    # matter what Sec-Fetch-Site claims (or omits). Imported lazily so this
    # route-level helper does not pull the middleware in at import time.
    from src.api.middleware.authentication import AuthenticationMiddleware

    return not AuthenticationMiddleware._origin_allowed(request)
