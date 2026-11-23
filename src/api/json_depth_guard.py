"""Pre-parse structural depth guard for JSON request bodies.

``MaxBodySizeMiddleware`` bounds the *bytes* of a request, but a body can be
small in bytes and still pathological in shape: ~100 KiB of nested ``[``/``{``
is enough to make CPython's ``json`` scanner raise ``RecursionError`` (and to
make every layer that renders that chained exception expensive). FastAPI and
the per-route readers only validate the decoded object's shape *after*
``json.loads`` has already walked the whole document, so the parser is still
paid for before the body is rejected.

This module scans the raw body *before* any JSON decoder runs and refuses
documents nested deeper than :data:`MAX_JSON_NESTING_DEPTH`. It is installed as
an inner middleware (inside ``MaxBodySizeMiddleware``), so the byte cap still
applies to the buffered body and this guard never duplicates it. The scan is
linear, non-recursive and string-aware: brackets inside JSON strings are
ignored, including escaped quotes/backslashes.

The ceiling is deliberately far above the strict per-endpoint shape limits
(federation/gateway use 8-12) so no legitimate payload is affected; it exists
solely to keep the decoder away from the recursion/stack boundary.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from .schemas.common import APIJSONResponse

#: Maximum container nesting accepted in a JSON request body. Well below the
#: interpreter recursion limit and the C scanner's stack boundary, but far
#: above any real API payload (the strictest route helpers allow 8-12).
MAX_JSON_NESTING_DEPTH = 64

_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_QUOTE = 0x22
_BACKSLASH = 0x5C
_OPEN = frozenset((0x5B, 0x7B))  # '[' '{'
_CLOSE = frozenset((0x5D, 0x7D))  # ']' '}'


class JSONTooDeep(Exception):
    """Raised when a raw JSON body exceeds :data:`MAX_JSON_NESTING_DEPTH`."""

    def __init__(self, depth: int, limit: int):
        super().__init__(f"JSON nesting depth {depth} exceeds {limit}")
        self.depth = depth
        self.limit = limit


def _scan_precise(data: bytes, limit: int) -> None:
    """Exact, string-aware depth scan (only run when the cheap bound trips)."""
    depth = 0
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
            if depth > limit:
                raise JSONTooDeep(depth, limit)
        elif byte in _CLOSE:
            depth -= 1


def scan_json_depth(data: bytes, limit: int = MAX_JSON_NESTING_DEPTH) -> None:
    """Reject raw JSON whose container nesting exceeds ``limit``.

    ``bytes.count`` is a C-speed upper bound: if the total number of opening
    brackets is within ``limit``, the nesting cannot exceed it either and no
    per-byte work is needed. Only bodies that trip that bound pay for the
    precise (still linear) string-aware scan. An attacker cannot make the
    cheap path expensive without already exceeding the byte cap enforced by
    the enclosing middleware.
    """
    if data.count(b"[") + data.count(b"{") <= limit:
        return
    _scan_precise(data, limit)


def _is_json_content_type(value: str | None) -> bool:
    if not value:
        return False
    main = value.split(";", 1)[0].strip().lower()
    return main == "application/json" or (
        main.startswith("application/") and main.endswith("+json")
    )


class JSONDepthGuardMiddleware(BaseHTTPMiddleware):
    """Reject over-nested JSON bodies before FastAPI decodes them.

    Reads the (already byte-capped) body, scans its raw nesting, and returns a
    413 without invoking the router when the document is too deep. Otherwise
    the body is replayed to downstream middleware/routes exactly as Starlette
    would do after ``Request.body()`` (it is cached on ``request._body``), so
    Pydantic body parsing, raw-body readers and streaming consumers all see
    the same bytes.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method not in _BODY_METHODS or not _is_json_content_type(
            request.headers.get("content-type")
        ):
            return await call_next(request)

        raw = await request.body()
        if raw:
            try:
                scan_json_depth(raw)
            except JSONTooDeep:
                return APIJSONResponse(
                    content={
                        "error": {
                            "code": 413,
                            "message": "JSON body nesting depth exceeds limit",
                            "max_depth": MAX_JSON_NESTING_DEPTH,
                        }
                    },
                    status_code=413,
                )
        return await call_next(request)
