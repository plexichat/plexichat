"""Gzip response compression.

Why this lives in the app instead of only in nginx: the client image
reverse-proxies ``/api/`` on the same origin, but a deployment is free to put
the API anywhere -- a bare ``uvicorn`` process, a Cloudflare Tunnel, a
platform that terminates TLS itself -- and those deployments would otherwise
send every JSON response uncompressed. Compressing in the app covers all of
them; nginx still compresses the static bundle, which this never sees.

Why not Starlette's ``GZipMiddleware``: it decides from ``Content-Length``
alone. That is fine for JSON, but this API also streams attachments (which can
be ranged, already-compressed video, or ``Content-Disposition: attachment``
exports) and serves user-uploaded media. Re-encoding a byte-range response
breaks the range, and gzipping an already-compressed JPEG or zip burns CPU for
roughly zero bytes saved. This middleware decides per response instead:
content type, disposition, existing encoding and status all have a say.

Streaming is incremental: each body chunk is flushed to the client with
``Z_SYNC_FLUSH`` so a compressed stream does not sit in zlib's buffer until the
next 8 KiB boundary. ``text/event-stream`` is never compressed (a gzip stream
buffers, which would stall server-sent events).

Large body chunks are deflated on the loop's default executor instead of
inline: an 816 KB JSON response cost 4.53 ms of event-loop time in the census,
stalling every other request sharing the worker. zlib releases the GIL, so a
worker thread genuinely overlaps with the loop; small chunks stay inline
because a thread hop would dominate their work.
"""

import asyncio
import zlib
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Content types that compress well and are worth the CPU. ``text/*`` is
# handled separately, with ``text/event-stream`` carved back out below.
COMPRESSIBLE_TYPES = frozenset(
    {
        "application/json",
        "application/ld+json",
        "application/manifest+json",
        "application/problem+json",
        "application/x-ndjson",
        "application/javascript",
        "application/x-javascript",
        "application/xml",
        "application/xhtml+xml",
        "application/wasm",
        "image/svg+xml",
    }
)

# Streaming text types that must stay uncompressed: a gzip stream buffers, so
# compressing them delays or stalls delivery of individual events.
UNCOMPRESSED_TEXT_TYPES = frozenset({"text/event-stream"})

# Statuses whose body must be left exactly as produced: a partial response's
# byte offsets are the whole point of the range, and 204/304 have no body at
# all. Everything outside 2xx (errors, redirects) is left alone too -- those
# bodies are tiny and a proxy may be rewriting the response.
_SKIP_STATUSES = frozenset({204, 206, 304})

#: Body chunks at or above this size are deflated on the loop's default
#: executor. The census measured 4.53 ms of loop time for an 816 KB JSON body;
#: a thread hop costs tens of microseconds, so below this threshold the hop
#: would dominate the work being moved (the same reasoning as the gateway's
#: inbound ``DECOMPRESS_OFFLOAD_MIN_BYTES``).
COMPRESS_OFFLOAD_MIN_BYTES = 16 * 1024


def _compress_chunk(compressor: Any, body: bytes, more_body: bool) -> bytes:
    """Feed one body chunk through the stream compressor and flush it.

    Module-level so it can run on a worker thread. The compressor is stateful,
    so the responder submits one chunk at a time and awaits each call: order is
    preserved and the zlib context is never used concurrently.
    """
    chunk = compressor.compress(body)
    chunk += compressor.flush(zlib.Z_SYNC_FLUSH if more_body else zlib.Z_FINISH)
    return chunk


def is_compressible_type(content_type: str) -> bool:
    """Whether a media type is worth gzipping."""
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type:
        return False
    if media_type in UNCOMPRESSED_TEXT_TYPES:
        return False
    if media_type.startswith("text/"):
        return True
    return media_type in COMPRESSIBLE_TYPES


def _client_accepts_gzip_without_range(scope: Scope) -> bool:
    """Decide gzip eligibility for a request in a single pass over raw headers.

    ``CompressionMiddleware.__call__`` runs on every HTTP request, including the
    vast majority of clients that never advertise gzip. The old decision built
    ``Headers(scope=scope)`` just to read two values, and Starlette's ``Headers``
    eagerly does ``scope["headers"] = list(scope["headers"])`` -- copying the
    *whole* header list -- then ``.get("accept-encoding")`` and ``"range" in ...``
    each walked that list again. That is fixed cost paid by every request.

    Reading the raw ASGI header list once, keeping only what the old decision
    actually used, is byte-for-byte equivalent:

    * ``Headers.get("accept-encoding", "")`` returns the FIRST such value
      decoded as Latin-1 (later duplicates are ignored); we keep the first raw
      value and look for the ASCII substring ``gzip``. Latin-1 maps ASCII bytes
      to themselves, so the byte and decoded-string substring tests agree.
    * ``"range" in Headers`` is true when any header key equals ``b"range"``;
      we return early on the first such key (same truth value).

    ASGI allows ``scope["headers"]`` to be any iterable, and ``Headers`` also
    normalizes it to a list as a side effect. Preserve that for non-list scopes;
    the common list case is simply no longer copied.
    """
    headers = scope["headers"]
    if not isinstance(headers, list):
        headers = scope["headers"] = list(headers)

    accept_encoding = b""
    seen_accept_encoding = False
    for name, value in headers:
        if name == b"accept-encoding":
            if not seen_accept_encoding:
                accept_encoding = value
                seen_accept_encoding = True
        elif name == b"range":
            return False
    return b"gzip" in accept_encoding


class CompressionMiddleware:
    """Gzip responses a client asked for and that are worth compressing.

    Skipped entirely when the client did not advertise ``gzip``, when the
    request carries a ``Range`` header (ranges are answered with byte offsets
    the client already computed against the identity representation), or for
    non-HTTP scopes (the WebSocket gateway).
    """

    def __init__(
        self,
        app: ASGIApp,
        minimum_size: int = 1024,
        compresslevel: int = 6,
    ) -> None:
        self.app = app
        self.minimum_size = minimum_size
        # 6 is the knee of the gzip curve: within a few percent of level 9 on
        # JSON for a fraction of the CPU. The static bundle is precompressed
        # at level 9 at build time, where the cost is paid once.
        self.compresslevel = compresslevel

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if not _client_accepts_gzip_without_range(scope):
            await self.app(scope, receive, send)
            return

        responder = _GzipResponder(self.app, self.minimum_size, self.compresslevel)
        await responder(scope, receive, send)


class _GzipResponder:
    """Wrap ``send`` and gzip the body of compressible responses."""

    def __init__(self, app: ASGIApp, minimum_size: int, compresslevel: int) -> None:
        self.app = app
        self.minimum_size = minimum_size
        self.compresslevel = compresslevel
        self.send: Send = _unattached_send
        self.start_message: Message | None = None
        self.compress = False
        self.compressor: Any = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        self.send = send
        await self.app(scope, receive, self.send_with_compression)

    def _should_compress(self, message: Message) -> bool:
        status = message.get("status", 200)
        if status < 200 or status >= 300 or status in _SKIP_STATUSES:
            return False

        headers = Headers(raw=message["headers"])
        # Some upstream layer already encoded (or encrypted) the body; a second
        # encoding would be nested gzip the client cannot see through.
        if headers.get("content-encoding"):
            return False

        if not is_compressible_type(headers.get("content-type", "")):
            return False

        # A download is handed to the user as-is; re-encoding it also strips the
        # octet-exact length clients use for progress and resume.
        if "attachment" in headers.get("content-disposition", "").lower():
            return False

        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) < self.minimum_size:
                    return False
            except ValueError:
                # Unparseable length: fall through and compress. The body is
                # streamed, so there is no declared length to trust anyway.
                pass
        return True

    async def send_with_compression(self, message: Message) -> None:
        message_type = message["type"]

        if message_type == "http.response.start":
            self.start_message = message
            self.compress = self._should_compress(message)
            if self.compress:
                headers = MutableHeaders(raw=message["headers"])
                # The compressed length is unknown until the body is done, so
                # the declared length must go; the server falls back to chunked
                # transfer-encoding.
                if "content-length" in headers:
                    del headers["content-length"]
                headers["content-encoding"] = "gzip"
                headers.add_vary_header("Accept-Encoding")
            await self.send(message)
            return

        if message_type == "http.response.pathsend":
            # ``sendfile`` responses are produced by the server, not by us; the
            # start message already went out, so pass the pathsend through.
            await self.send(message)
            return

        if message_type != "http.response.body":
            await self.send(message)
            return

        if not self.compress:
            await self.send(message)
            return

        if self.compressor is None:
            # 16 + MAX_WBITS selects the gzip wrapper (header + CRC) instead of
            # a bare deflate stream.
            self.compressor = zlib.compressobj(
                self.compresslevel, zlib.DEFLATED, 16 + zlib.MAX_WBITS
            )

        body = message.get("body", b"") or b""
        more_body = message.get("more_body", False)
        # Z_SYNC_FLUSH per chunk keeps a streamed response flowing instead of
        # holding bytes back until zlib's internal buffer fills. Large chunks
        # run on a worker thread so one big JSON response cannot stall every
        # other request on the event loop.
        if len(body) >= COMPRESS_OFFLOAD_MIN_BYTES:
            chunk = await asyncio.to_thread(
                _compress_chunk, self.compressor, body, more_body
            )
        else:
            chunk = _compress_chunk(self.compressor, body, more_body)
        message["body"] = chunk
        await self.send(message)


async def _unattached_send(message: Message) -> None:  # pragma: no cover
    raise RuntimeError("send awaitable not set")
