"""Pre-parse structural guard for JSON request bodies.

``MaxBodySizeMiddleware`` bounds the *bytes* of a request, but a body can be
small in bytes and still pathological in shape: ~100 KiB of nested ``[``/``{``
is enough to make CPython's ``json`` scanner raise ``RecursionError`` (and to
make every layer that renders that chained exception expensive), while a few
megabytes of flat ``"k":0,`` make it allocate hundreds of thousands of dict
entries. FastAPI and the per-route readers only validate the decoded object's
shape *after* ``json.loads`` has already walked the whole document, so the
parser is still paid for before the body is rejected.

This module scans the raw body *before* any JSON decoder runs and refuses
documents that exceed either :data:`MAX_JSON_NESTING_DEPTH` (depth) or
:data:`MAX_JSON_CONTAINER_ENTRIES` (breadth -- total object keys / array items
across all containers). It is installed as an inner middleware (inside
``MaxBodySizeMiddleware``), so the byte cap still applies to the buffered body
and this guard never duplicates it. Both scans are linear and non-recursive
and string-aware: brackets and commas inside JSON strings are ignored,
including escaped quotes/backslashes.

The ceilings are deliberately far above the strict per-endpoint shape limits
(federation/gateway use 8-12, PlexiSum operations cap 2 000 cells) so no
legitimate payload is affected; they exist solely to keep the decoder away from
the recursion/stack boundary and from unbounded allocation.
"""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .schemas.common import APIJSONResponse

#: Maximum container nesting accepted in a JSON request body. Well below the
#: interpreter recursion limit and the C scanner's stack boundary, but far
#: above any real API payload (the strictest route helpers allow 8-12).
MAX_JSON_NESTING_DEPTH = 64

#: Maximum number of object keys + array items accepted in a JSON request
#: body, counted across every container. A flat 200k-key object is only ~2.5 MB
#: (well under the raw-byte cap) yet costs the decoder hundreds of thousands of
#: dict entries before validation. 50 000 is far above every bounded route
#: schema while keeping the worst-case pre-validation allocation finite.
MAX_JSON_CONTAINER_ENTRIES = 50_000

_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_QUOTE = 0x22
_BACKSLASH = 0x5C
_OPEN = frozenset((0x5B, 0x7B))  # '[' '{'
_CLOSE = frozenset((0x5D, 0x7D))  # ']' '}'
_COMMA = 0x2C


class JSONStructureError(Exception):
    """Base class for structural limits enforced before decoding."""


class JSONTooDeep(JSONStructureError):
    """Raised when a raw JSON body exceeds :data:`MAX_JSON_NESTING_DEPTH`."""

    def __init__(self, depth: int, limit: int):
        super().__init__(f"JSON nesting depth {depth} exceeds {limit}")
        self.depth = depth
        self.limit = limit


class JSONTooWide(JSONStructureError):
    """Raised when a raw JSON body exceeds :data:`MAX_JSON_CONTAINER_ENTRIES`."""

    def __init__(self, entries: int, limit: int):
        super().__init__(f"JSON container entries {entries} exceeds {limit}")
        self.entries = entries
        self.limit = limit


def _scan_precise(data: bytes, depth_limit: int, entry_limit: int | None) -> None:
    """Exact, string-aware depth/entry scan (only run when a cheap bound trips)."""
    depth = 0
    # One entry per container (its first item needs no comma) plus one per
    # separator outside a string. This is an upper bound on the decoded
    # object's total key/item count and needs no state machine beyond strings.
    entries = 0
    in_string = False
    escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == _BACKSLASH:
                escaped = True
            elif byte == _QUOTE:
                in_string = False
            continue
        if byte == _QUOTE:
            in_string = True
        elif byte in _OPEN:
            depth += 1
            entries += 1
            if depth > depth_limit:
                raise JSONTooDeep(depth, depth_limit)
            if entry_limit is not None and entries > entry_limit:
                raise JSONTooWide(entries, entry_limit)
        elif byte in _CLOSE:
            depth -= 1
        elif byte == _COMMA:
            entries += 1
            if entry_limit is not None and entries > entry_limit:
                raise JSONTooWide(entries, entry_limit)


def scan_json_depth(
    data: bytes,
    limit: int = MAX_JSON_NESTING_DEPTH,
    max_entries: int | None = MAX_JSON_CONTAINER_ENTRIES,
) -> None:
    """Reject raw JSON that exceeds the structural ceilings.

    ``bytes.count`` is a C-speed upper bound: if the total number of opening
    brackets is within ``limit``, the nesting cannot exceed it either; likewise
    a document with at most ``max_entries`` commas plus container opens cannot
    decode into more entries than that. Only bodies that trip a bound pay for
    the precise (still linear) string-aware scan. An attacker cannot make the
    cheap path expensive without already exceeding the byte cap enforced by
    the enclosing middleware.

    ``max_entries=None`` disables the breadth check for callers that only care
    about depth; the middleware never disables it for bodies it parses.
    """
    opens = data.count(b"[") + data.count(b"{")
    if opens <= limit:
        if max_entries is None or data.count(b",") + opens <= max_entries:
            return
    _scan_precise(data, limit, max_entries)


def _is_json_content_type(value: str | None) -> bool:
    if not value:
        return False
    main = value.split(";", 1)[0].strip().lower()
    return main == "application/json" or (
        main.startswith("application/") and main.endswith("+json")
    )


class JSONDepthGuardMiddleware:
    """Reject structurally abusive JSON bodies before FastAPI decodes them.

    Reads the (already byte-capped) body, scans its raw nesting and entry count,
    and returns a 413 without invoking the router when a ceiling is exceeded.
    Otherwise the body is replayed to downstream middleware/routes exactly as
    Starlette's ``Request.body()`` cache does, so Pydantic body parsing,
    raw-body readers and streaming consumers all see the same bytes.

    Pure ASGI on purpose: the previous ``BaseHTTPMiddleware`` form paid a task
    group, two memory-object streams and a request/response copy on *every*
    request, including the GET/HEAD traffic this layer has nothing to say
    about (it only ever inspects JSON bodies). The fast path here is the same
    early return the dispatch had, without the machinery around it.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return

        content_type = None
        for name, value in scope.get("headers") or ():
            if name.lower() == b"content-type":
                content_type = value.decode("latin-1")
                break
        if not _is_json_content_type(content_type):
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] != "http.request":
                # The client went away before the body completed. Hand the
                # disconnect downstream instead of scanning a partial body.
                disconnect = message

                async def _disconnect_receive() -> Message:
                    return disconnect

                await self.app(scope, _disconnect_receive, send)
                return
            chunks.append(message.get("body", b"") or b"")
            if not message.get("more_body", False):
                break

        raw = b"".join(chunks)
        if not raw:
            await self.app(scope, receive, send)
            return

        try:
            scan_json_depth(raw)
        except JSONTooDeep as exc:
            await APIJSONResponse(
                content={
                    "error": {
                        "code": 413,
                        "message": "JSON body nesting depth exceeds limit",
                        "max_depth": exc.limit,
                    }
                },
                status_code=413,
            )(scope, receive, send)
            return
        except JSONTooWide as exc:
            await APIJSONResponse(
                content={
                    "error": {
                        "code": 413,
                        "message": "JSON body container entries exceed limit",
                        "max_entries": exc.limit,
                    }
                },
                status_code=413,
            )(scope, receive, send)
            return

        async def _replay_receive() -> Message:
            # Mirrors Starlette's ``_CachedRequest.wrapped_receive`` once
            # ``request.body()`` has cached the bytes: every downstream reader
            # gets the complete body, and none of them touches the socket.
            return {"type": "http.request", "body": raw, "more_body": False}

        await self.app(scope, _replay_receive, send)
