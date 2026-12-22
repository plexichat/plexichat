"""
PlexiJoin federation manager for inter-instance connections.

Handles outbound joins, inbound requests, traffic tracking, and health checks.
"""

import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple, cast

from src.core.admin.logging import AdminLogEntry
from src.core.security.hardening import HardeningViolation, require_identifier
from src.core.webhooks.url_safety import redact_url
from src.utils.security import DiscardingCookieJar

from .validation import (
    bound_direction,
    bound_id,
    bound_message_count,
    bound_pagination,
    bound_text,
    validate_nonce,
    validate_room_payload,
    validate_shared_key,
    validate_timestamp,
)

# This module logs through a plain ``logging.getLogger(__name__)`` logger, not
# ``AppLogger``, so it never receives the on-disk ``SanitizingFilter``. Among
# its call sites, ``send_join_request``/``send_message`` log ``result["error"]``
# from ``_post_signed`` -- text derived from an outbound call to a (semi-trusted,
# possibly hostile) remote instance and from exception messages. That value is
# not run through any control-character validation, so a U+0085 (NEL),
# U+2028/U+2029 or bidi control can forge extra entries in the captured
# disk/SIEM log (CWE-117). Install the same sink-level guard ``AppLogger`` uses
# so every line from this module -- including messages built from exception
# text -- is neutralised. The guard escapes control characters visibly rather
# than dropping them, keeping audit content readable.
from src.utils.common_utils.utils.logger.core import SanitizingFilter

logger = logging.getLogger(__name__)

# Keyset cursor: ``"<created_at>:<id>"``, the pair the caller already sees on
# every returned row. Parsed and bounded here so a hostile cursor is rejected
# before it can reach SQL; a cursor that fails any check is a 400, never a
# silently-widened page.
_CURSOR_PART = re.compile(r"[0-9]{1,19}")
_MAX_CURSOR_COMPONENT = 2**63 - 1

# Every forwarded artifact op fans out to all active federation links. Keep
# traffic-accounting statements bounded per op instead of issuing one
# INSERT + UPDATE per peer.
_TRAFFIC_BATCH_SIZE = 64

# Every forwarded artifact op fans out to all active federation links. Resolve
# the whole link set with one bounded ``IN`` query per chunk instead of issuing
# ``get_connection`` (one SELECT + one AEAD decrypt) once per peer.
_CONNECTION_LOOKUP_CHUNK_SIZE = 500


def _parse_keyset_cursor(before: Any, kind: str) -> Tuple[int, int]:
    """Return ``(sort_key, id)`` for a keyset cursor, or raise."""
    if not isinstance(before, str) or len(before) > 64:
        raise HardeningViolation(f"invalid {kind} cursor")
    parts = before.split(":")
    if len(parts) != 2 or not all(_CURSOR_PART.fullmatch(p) for p in parts):
        raise HardeningViolation(f"invalid {kind} cursor")
    sort_key, row_id = int(parts[0]), int(parts[1])
    if sort_key > _MAX_CURSOR_COMPONENT or row_id > _MAX_CURSOR_COMPONENT:
        raise HardeningViolation(f"invalid {kind} cursor")
    return sort_key, row_id


logger.addFilter(SanitizingFilter())

# Inbound route paths on the REMOTE instance that this instance POSTs to.
# Mirrors the routes registered in ``src/api/routes/federation.py``.
FEDERATION_JOIN_REQUEST_PATH = "/api/v1/federation/join-request"
FEDERATION_MESSAGE_PATH = "/api/v1/federation/message"


class RemoteURLBlockedError(ValueError):
    """A remote federation URL failed SSRF validation (scheme/private IP)."""


class PlexiJoinRequestTimeout(TimeoutError):
    """A remote peer did not finish the exchange within the request deadline.

    ``httpx``'s ``timeout`` is per socket operation, not a total budget: a peer
    that trickles one byte just inside the read timeout (or stalls between
    chunks) keeps every read "successful" and can pin a worker for days. The
    transport enforces an overall deadline and raises this instead.
    """


def _reject_url_credentials(remote_url: str) -> None:
    """Refuse userinfo embedded in a remote URL before it is stored or echoed.

    ``create_connection`` persists ``remote_url`` verbatim and the admin read
    serializers return it through ``redact_secrets``, which does not recognise
    URL userinfo. A ``https://user:pass@host`` value therefore leaked the
    credential to every admin with read access and to outbound error logs.
    Reject it at every entry point without DNS resolution (no resolution oracle).
    """
    from urllib.parse import urlparse

    parsed = urlparse(remote_url)
    if parsed.username or parsed.password:
        raise RemoteURLBlockedError("remote_url must not embed credentials")


def _sign_payload(
    shared_key: str,
    body: bytes,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> str:
    """HMAC-SHA256 signature over the federation envelope.

    Envelope fields are encoded as UTF-8 rather than ASCII: identical bytes
    for the ASCII timestamp/nonce the transports actually emit, but a
    non-ASCII value no longer escapes as ``UnicodeEncodeError`` (the
    receiving side pins envelope fields to ASCII and rejects anything else).
    Non-string inputs are a programming error, reported as ``TypeError``
    instead of a bare ``AttributeError`` from ``.encode``.
    """
    import hashlib
    import hmac as _hmac

    if not isinstance(shared_key, str):
        raise TypeError("shared_key must be a string")
    material = body
    if timestamp is not None and nonce is not None:
        if not isinstance(timestamp, str) or not isinstance(nonce, str):
            raise TypeError("timestamp and nonce must be strings")
        material += b"\n" + timestamp.encode("utf-8") + b"\n" + nonce.encode("utf-8")
    return _hmac.new(shared_key.encode("utf-8"), material, hashlib.sha256).hexdigest()


def resolve_remote_target(remote_url: str) -> Tuple[str, str]:
    """SSRF-validate a caller-supplied remote instance URL.

    Requires an https scheme and rejects URLs whose hostname resolves to a
    private/reserved IP using the shared URLValidator from utils.security.

    Returns:
        ``(hostname, resolved_ip)`` for the address the validator approved.

    Raises:
        RemoteURLBlockedError: when the URL is not acceptable.
    """
    if not remote_url or not isinstance(remote_url, str):
        raise RemoteURLBlockedError("remote_url is required")
    parsed_scheme = remote_url.split("://", 1)[0].lower() if "://" in remote_url else ""
    if parsed_scheme != "https":
        raise RemoteURLBlockedError("remote_url must use the https scheme")
    # The shared outbound gate (``parse_outbound_url``) refuses embedded
    # credentials, but this path called URLValidator directly and skipped that
    # check. A PlexiJoin remote URL is stored verbatim and echoed back by the
    # /join/list serializer (and folded into ``remote_instance_id`` from
    # ``urlparse(url).netloc``), so a ``https://user:pass@host`` value leaks the  # pragma: allowlist secret
    # secret to every admin with read access and to logs, and re-sends it on
    # each outbound delivery. Refuse it here, before DNS resolution, just like
    # the shared gate does -- and at creation time too (see create_connection).
    _reject_url_credentials(remote_url)
    try:
        from src.utils.security import URLValidator

        return URLValidator().validate_url_for_request(remote_url)
    except ImportError:  # pragma: no cover - security utils always present
        raise RemoteURLBlockedError("URL validator unavailable")
    except ValueError as e:
        raise RemoteURLBlockedError(f"remote_url blocked: {e}")


def validate_remote_url(remote_url: str) -> None:
    """SSRF-validate a remote instance URL, discarding the resolution.

    Prefer :func:`resolve_remote_target`: a caller about to make a request
    needs the IP the check approved, or the HTTP client resolves the name
    again and a rebinding host can answer differently the second time.
    """
    resolve_remote_target(remote_url)


def _tls_verify() -> Any:
    """Trust bundle for outbound federation TLS.

    ``httpx``'s default lives in ``certifi`` and is not affected by
    ``SSL_CERT_FILE``; ``trust_env=False`` additionally discards proxy and CA
    settings. Deployments (and the self-test's throwaway CA) publish private
    CAs through ``SSL_CERT_FILE``, so honour it explicitly while still
    verifying the remote certificate against that bundle.
    """
    return os.environ.get("SSL_CERT_FILE") or True


def _pinned_target(
    url: str, hostname: str, resolved_ip: str
) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """Return ``(request_url, headers, extensions)`` aimed at ``resolved_ip``.

    Thin wrapper over the shared builder so a malformed port surfaces as the
    same blocked-URL error the rest of this module raises.
    """
    from src.utils.security import pinned_request_target

    try:
        return pinned_request_target(url, hostname, resolved_ip)
    except ValueError as exc:
        raise RemoteURLBlockedError(f"remote_url blocked: {exc}") from exc


# Connection-pooled AsyncClients per event loop and peer hostname, shared by
# every outbound federation call to that peer. Each call used to build (and
# tear down) its own client:
# constructing an ``httpx.AsyncClient`` alone builds an SSL context and loads
# the CA bundle (~30 ms in the reference environment), and every request then
# paid a fresh TCP + TLS handshake to the peer only to discard the warm
# connection. ``AsyncClient`` is safe for concurrent use on its loop, so reuse
# it. The pool is bound to the loop that created it (asyncio primitives are not
# thread-safe), so the cache is keyed by the running loop and
# ``_get_http_client`` never hands a caller a client from another loop.
_PLEXIJOIN_HTTP_CLIENT: Any = None
_PLEXIJOIN_HTTP_CLIENT_LOOP: Any = None
# Per-hostname clients, keyed by (event loop, normalised hostname). A single
# pooled client is NOT safe to share across peers: federation requests are
# IP-pinned, so the request URL httpx pools by is ``https://<pinned-ip>:443``
# and the real peer survives only in the Host header and the ``sni_hostname``
# extension. httpcore's pool keys connections by that URL origin alone
# (scheme/host/port) and applies the SNI extension only when a connection is
# first opened, so two peers whose names resolve to the same address would
# reuse one warm TLS connection -- the signed envelope minted for peer B
# would travel over peer A's already-authenticated TLS session (and B's
# certificate would never be checked). One client (one pool) per hostname
# keeps a warm connection usable only for the peer it was opened to, while
# still reusing the client -- and its SSL context -- per peer.
_PLEXIJOIN_HTTP_CLIENTS: Dict[Tuple[Any, str], Any] = {}
# Every federation request carries an explicit deadline. A peer that accepts
# the TCP/TLS connection and then stalls must not pin a request task (or a
# pooled connection) forever.
_PLEXIJOIN_REQUEST_TIMEOUT_SECONDS = 10.0
# The response body of a federation call comes from a remote instance and is
# never trusted: only the status code is consumed by ``_post_signed``, and the
# health probe's JSON is informational. A buffered ``client.post()``/``get()``
# makes httpx read -- and content-decode -- the whole body before returning, so
# a hostile or compromised peer could answer with an endless body or a
# gzip/br/zstd bomb and exhaust the worker's memory even though the request
# timeout bounds each socket read. Real clients are driven through ``stream()``
# and at most this many raw (still-encoded) bytes are read: enough for a health
# payload or a short error page, far too little to buffer a bomb. Size alone is
# not enough: the httpx timeout is per read, so ``_request_bounded`` also
# enforces ``timeout`` as a TOTAL deadline around the whole exchange -- a peer
# that trickles bytes just inside the read timeout cannot pin the worker.
MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES = 64 * 1024
_PLEXIJOIN_HTTP_CLIENT_LOCK = threading.Lock()
_PLEXIJOIN_TRANSPORT_STATS = {"client_constructions": 0, "sends": 0}


def get_plexijoin_transport_stats() -> Dict[str, int]:
    """Counters for the shared PlexiJoin transport client (monitoring/tests)."""
    with _PLEXIJOIN_HTTP_CLIENT_LOCK:
        return dict(_PLEXIJOIN_TRANSPORT_STATS)


def _reset_plexijoin_http_client() -> None:
    """Drop the cached clients. Tests use this when swapping in a fake httpx."""
    global _PLEXIJOIN_HTTP_CLIENT, _PLEXIJOIN_HTTP_CLIENT_LOOP
    with _PLEXIJOIN_HTTP_CLIENT_LOCK:
        _PLEXIJOIN_HTTP_CLIENTS.clear()
        _PLEXIJOIN_HTTP_CLIENT = None
        _PLEXIJOIN_HTTP_CLIENT_LOOP = None


def _reset_plexijoin_transport_stats() -> None:
    """Zero the transport counters so a test's delta is its own. Test-only."""
    with _PLEXIJOIN_HTTP_CLIENT_LOCK:
        _PLEXIJOIN_TRANSPORT_STATS["client_constructions"] = 0
        _PLEXIJOIN_TRANSPORT_STATS["sends"] = 0


def _normalized_peer_host(hostname: Any) -> str:
    """Pool key for one peer: case- and trailing-dot-insensitive hostname."""
    return str(hostname or "").lower().rstrip(".")


def _get_http_client(hostname: Any = "") -> Any:
    """Return the pooled federation client for ``hostname`` on this loop.

    Clients are keyed by (running loop, normalised hostname) -- never shared
    across peers. See ``_PLEXIJOIN_HTTP_CLIENTS``: an IP-pinned request URL
    pools by pinned-IP origin alone, so a shared client could hand peer B's
    signed envelope a warm TLS connection opened for peer A when both names
    resolve to the same address. The no-argument form lazily builds the
    default-host client for callers/tests that do not name a peer.
    """
    import asyncio

    import httpx

    global _PLEXIJOIN_HTTP_CLIENT, _PLEXIJOIN_HTTP_CLIENT_LOOP
    loop = asyncio.get_running_loop()
    key = (loop, _normalized_peer_host(hostname))
    client = _PLEXIJOIN_HTTP_CLIENTS.get(key)
    if client is not None and not client.is_closed:
        _PLEXIJOIN_HTTP_CLIENT = client
        _PLEXIJOIN_HTTP_CLIENT_LOOP = loop
        return client
    with _PLEXIJOIN_HTTP_CLIENT_LOCK:
        # A client built for another (now closed) loop must not be handed
        # out on this one; drop those stale entries like the old
        # single-client replacement did.
        for stale in [k for k in _PLEXIJOIN_HTTP_CLIENTS if k[0] is not loop]:
            del _PLEXIJOIN_HTTP_CLIENTS[stale]
        client = _PLEXIJOIN_HTTP_CLIENTS.get(key)
        if client is None or client.is_closed:
            client = httpx.AsyncClient(
                timeout=_PLEXIJOIN_REQUEST_TIMEOUT_SECONDS,
                trust_env=False,
                verify=_tls_verify(),
                follow_redirects=False,
                # Pooled across remotes at pinned IPs: never store or replay
                # one remote's Set-Cookie to another remote/vhost.
                cookies=DiscardingCookieJar(),
            )
            _PLEXIJOIN_HTTP_CLIENTS[key] = client
            _PLEXIJOIN_TRANSPORT_STATS["client_constructions"] += 1
        _PLEXIJOIN_HTTP_CLIENT = client
        _PLEXIJOIN_HTTP_CLIENT_LOOP = loop
        return client


def _count_http_send() -> None:
    with _PLEXIJOIN_HTTP_CLIENT_LOCK:
        _PLEXIJOIN_TRANSPORT_STATS["sends"] += 1


async def _read_bounded_body(response: Any) -> Tuple[bytes, bool]:
    """Read at most :data:`MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES` raw bytes.

    ``aiter_raw`` is used deliberately: the decoded iterator would run the
    content decoder on a peer-chosen gzip/br/zstd body, which is exactly the
    bomb this bound defends against. The caller owns ``response`` and closes
    it; a broken drain never masks the status already received.

    Returns ``(raw, complete)``. ``complete`` is False when the body crossed
    the cap or the raw stream broke: the capped prefix is then not the peer's
    whole document, so it must never be parsed.
    """
    body = bytearray()
    complete = False
    try:
        async for chunk in response.aiter_raw():
            body.extend(chunk)
            if len(body) > MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES:
                del body[MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES:]
                break
        else:
            complete = True
    except Exception:
        logger.debug("Could not drain PlexiJoin response body", exc_info=True)
    return bytes(body), complete


def _parse_bounded_json(raw: bytes, *, complete: bool) -> Any:
    """Parse a capped response body; ``None`` unless it was read completely.

    A JSON scalar has no closing delimiter, so a prefix cut at the cap (the
    first digits of a longer number, ``true``) is itself valid JSON, and a
    complete value followed only by whitespace parses even when the peer's
    document continues. Refuse an incomplete read instead of reporting a
    value the peer never finished sending.
    """
    if not complete:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


async def _request_bounded(
    client: Any,
    method: str,
    request_url: str,
    *,
    headers: Dict[str, str],
    extensions: Dict[str, Any],
    timeout: float,
    content: Optional[bytes] = None,
    parse_json: bool = False,
) -> Tuple[int, Any]:
    """Issue one request without materialising the peer's response body.

    Returns ``(status_code, parsed_json_or_None)``. With ``parse_json`` the
    body is parsed only for a 200 (the health probe's informational payload),
    exactly as the old buffered ``response.json() if is_reachable`` did.
    Streaming clients are driven through ``stream()`` and their body is read
    through :func:`_read_bounded_body`; minimal test doubles that expose only
    ``get``/``post`` keep the buffered call shape.
    """
    stream: Any = getattr(client, "stream", None)
    if not callable(stream):
        if method == "GET":
            response = await client.get(
                request_url,
                headers=headers,
                extensions=extensions,
                timeout=timeout,
            )
        else:
            response = await client.post(
                request_url,
                content=content,
                headers=headers,
                extensions=extensions,
                timeout=timeout,
            )
        status_code = int(response.status_code)
        payload = None
        if parse_json and status_code == 200:
            try:
                payload = response.json()
            except Exception:
                payload = None
        return status_code, payload

    kwargs: Dict[str, Any] = {
        "headers": headers,
        "extensions": extensions,
        "timeout": timeout,
    }
    if content is not None:
        kwargs["content"] = content
    stream_call: Any = stream

    async def _exchange() -> Tuple[int, bytes, bool]:
        async with stream_call(method, request_url, **kwargs) as response:
            status = int(response.status_code)
            raw_body, complete_body = await _read_bounded_body(response)
        return status, raw_body, complete_body

    # ``timeout`` is handed to httpx as a per-operation timeout AND enforced
    # here as a total deadline for the whole exchange (headers included). A
    # peer that sends a byte just inside every read timeout -- or stalls
    # between chunks -- would otherwise hold the worker far longer than the
    # configured timeout; ``wait_for`` cancels the exchange and closes the
    # response through its context manager.
    import asyncio

    try:
        status_code, raw, complete = await asyncio.wait_for(
            _exchange(), timeout=timeout
        )
    except asyncio.TimeoutError as exc:
        raise PlexiJoinRequestTimeout(
            f"federation peer did not respond within {timeout:g}s"
        ) from exc
    return status_code, (
        _parse_bounded_json(raw, complete=complete)
        if parse_json and status_code == 200
        else None
    )


class PlexiJoinManager:
    """Manages PlexiJoin federation operations."""

    def __init__(self, db, admin_logger=None, encryption_service=None):
        """
        Initialize PlexiJoin manager.

        Args:
            db: Database instance
            admin_logger: Admin audit logger
            encryption_service: Encryption service for shared keys
        """
        self.db = db
        self.admin_logger = admin_logger
        self.encryption_service = encryption_service

    def _ensure_replay_nonce_table(self) -> None:
        """Ensure replay state exists for both fresh and upgraded databases."""
        try:
            self.db.execute(
                """
                CREATE TABLE IF NOT EXISTS plexijoin_replay_nonces (
                    connection_id INTEGER NOT NULL,
                    nonce TEXT NOT NULL,
                    seen_at INTEGER NOT NULL,
                    PRIMARY KEY (connection_id, nonce),
                    FOREIGN KEY (connection_id)
                        REFERENCES plexijoin_connections(id) ON DELETE CASCADE
                )
                """
            )
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS idx_plexijoin_replay_seen "
                "ON plexijoin_replay_nonces(seen_at)"
            )
        except Exception as exc:  # pragma: no cover - surfaced on use
            logger.error("plexijoin: could not ensure replay table: %s", exc)
            raise

    def consume_replay_nonce(
        self, connection_id: int, nonce: str, timestamp: int, max_skew: int = 300
    ) -> bool:
        """Atomically claim a fresh federation nonce within the clock window."""
        try:
            nonce = validate_nonce(nonce)
            timestamp = validate_timestamp(timestamp)
        except Exception:
            return False
        now = int(time.time())
        if abs(now - timestamp) > max_skew:
            return False

        self._ensure_replay_nonce_table()
        # INSERT OR IGNORE is translated to the PostgreSQL equivalent by the
        # database dialect. Exactly one concurrent request can claim a nonce.
        #
        # ``seen_at`` stores the MESSAGE timestamp, not the wall-clock time we
        # happened to process the request. A signed request is accepted while
        # its timestamp is within +/- max_skew of "now", so a replay stays valid
        # until ``timestamp + max_skew``. The cleanup below prunes rows older
        # than ``now - max_skew``; using the timestamp here makes that boundary
        # line up exactly with the last instant the signature is still fresh.
        # Storing the processing time instead let a peer pick a near-future
        # timestamp: the nonce row was pruned while the timestamp was still
        # inside the skew window, reopening the request to replay.
        claimed = self.db.insert_or_ignore(
            "plexijoin_replay_nonces",
            ["connection_id", "nonce", "seen_at"],
            (int(connection_id), nonce, timestamp),
        )
        if claimed:
            try:
                self.db.execute(
                    "DELETE FROM plexijoin_replay_nonces WHERE seen_at < ?",
                    (now - max_skew,),
                )
            except Exception:
                logger.debug("plexijoin: replay nonce cleanup failed", exc_info=True)
        return bool(claimed)

    def _encrypt_key(self, shared_key: str) -> str:
        """Encrypt shared key using keyring infrastructure."""
        if self.encryption_service:
            return self.encryption_service.encrypt(shared_key)
        raise RuntimeError("Encryption service not available")

    def _decrypt_key(self, encrypted_key: str) -> str:
        """Decrypt shared key using keyring infrastructure."""
        if self.encryption_service:
            return self.encryption_service.decrypt(encrypted_key)
        raise RuntimeError("Encryption service not available")

    # === Outbound Connections ===

    def list_connections(
        self,
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 50,
        *,
        decrypt_keys: bool = True,
        before: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List all outbound federation connections.

        ``decrypt_keys=False`` is the read-only/admin path: the admin
        serializer never emits ``shared_key``, so decrypting one per row is
        pure work (O(page size) AEAD calls) on a hot endpoint. Callers that
        actually federate (``artifacts``, outbound transport) keep the default
        ``True`` and still receive the plaintext key.

        ``before`` is an opt-in keyset cursor: the ``"<created_at>:<id>"`` pair
        of the last row a caller saw. It replaces the OFFSET walk with a single
        tuple-range seek on the ``(created_at, id)`` index, so page depth does
        not change the cost. The OFFSET contract is untouched when it is None.
        """
        page, per_page = bound_pagination(page, per_page)
        where = ""
        params: List[Any] = []
        cursor = None
        if before is not None:
            cursor = _parse_keyset_cursor(before, "connection")

        if status:
            where = " WHERE status = ?"
            params.append(status)

        # Count the rows directly. The old code wrapped a full
        # ``SELECT ... ORDER BY created_at DESC`` in a derived table, so the
        # database sorted every matching row just to count it. The ORDER BY
        # belongs on the page query only; with the (status, created_at) index
        # the count is an index-only scan.
        total = self.db.fetch_one(
            "SELECT COUNT(*) AS total FROM plexijoin_connections" + where, params
        )["total"]

        if cursor is not None:
            # Tuple comparison matches the ``(created_at, id)`` index, so the
            # seek lands directly on the continuation point; the ``id`` half
            # keeps rows with equal ``created_at`` ordered and non-overlapping.
            query = (
                "SELECT * FROM plexijoin_connections"
                + (where + " AND " if where else " WHERE ")
                + "(created_at, id) < (?, ?)"
                + " ORDER BY created_at DESC, id DESC LIMIT ?"
            )
            connections = self.db.fetch_all(
                query, [*params, cursor[0], cursor[1], per_page]
            )
        else:
            query = (
                "SELECT * FROM plexijoin_connections"
                + where
                + " ORDER BY created_at DESC LIMIT ? OFFSET ?"
            )
            connections = self.db.fetch_all(
                query, [*params, per_page, (page - 1) * per_page]
            )
        if decrypt_keys:
            connections = [self._materialize_connection(c) for c in connections]

        return {
            "connections": connections,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    def get_connection(
        self, connection_id: int, *, decrypt_keys: bool = True
    ) -> Optional[Dict[str, Any]]:
        """Get a specific connection by ID.

        CORRECTNESS FIX: the previous implementation returned the
        raw row with ``shared_key_encrypted`` still encrypted, so
        every caller that needed the actual shared key had to call
        ``_decrypt_key`` themselves — and most didn't, leaving
        outbound federation silently broken (the encrypted blob was
        forwarded to the remote instance which could not decrypt it
        because the key was never written into a shared message).
        We now materialise the decrypted ``shared_key`` here so
        callers always see the plaintext they expect. Read-only callers (the
        admin GET endpoints, which never emit the key) can pass
        ``decrypt_keys=False`` to skip that work and the crypto dependency.
        """
        connection_id = bound_id(connection_id, "connection_id")
        row = self.db.fetch_one(
            "SELECT * FROM plexijoin_connections WHERE id = ?",
            (connection_id,),
        )
        if row is None:
            return None
        if decrypt_keys:
            return self._materialize_connection(row)
        # Read-only/admin path: no shared_key is emitted, so skip the AEAD
        # decrypt entirely (see ``list_connections``).
        return row

    def get_connections_bulk(self, connection_ids) -> Dict[int, Dict[str, Any]]:
        """Resolve many federation connections in bounded ``IN`` chunks.

        ``HttpFederationTransport`` fans every artifact op/event out to all
        active links. Calling :meth:`get_connection` once per link issued one
        ``SELECT ... WHERE id = ?`` (plus one AEAD decrypt) for each peer, so a
        single op cost N round trips for N links. This helper collapses that to
        ``ceil(N / _CONNECTION_LOOKUP_CHUNK_SIZE)`` queries while keeping every
        bind list below the backend parameter ceiling.

        Malformed ids are skipped exactly as in ``record_traffic_batch``. Rows
        are keyed by their own id, but a row outside the requested set is
        discarded (fail closed): a caller can never widen the fan-out by asking
        for one id and receiving another. A chunk whose read fails simply
        contributes no connections, mirroring the old per-id ``None`` on error
        so a transient store outage cannot break the delivery loop.
        """
        ids: List[int] = []
        for value in connection_ids or []:
            try:
                ids.append(bound_id(value, "connection_id"))
            except HardeningViolation:
                continue
        requested = set(ids)
        by_id: Dict[int, Dict[str, Any]] = {}
        if not requested:
            return by_id
        for start in range(0, len(ids), _CONNECTION_LOOKUP_CHUNK_SIZE):
            chunk = ids[start : start + _CONNECTION_LOOKUP_CHUNK_SIZE]
            placeholders = ", ".join("?" for _ in chunk)
            try:
                rows = self.db.fetch_all(
                    f"SELECT * FROM plexijoin_connections WHERE id IN ({placeholders})",
                    tuple(chunk),
                )
            except Exception as exc:  # pragma: no cover - transient store
                logger.debug("plexijoin: bulk connection lookup failed: %s", exc)
                continue
            for row in rows or []:
                try:
                    cid = bound_id(row["id"], "connection_id")
                except (HardeningViolation, KeyError, TypeError):
                    continue
                if cid not in requested:  # fail closed: never widen the fan-out
                    continue
                by_id[cid] = self._materialize_connection(dict(row))
        return by_id

    def _materialize_connection(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Decrypt the shared_key in-place for a connection row."""
        if row.get("shared_key_encrypted"):
            try:
                row["shared_key"] = self._decrypt_key(row["shared_key_encrypted"])
            except Exception as e:  # pragma: no cover -- keyring failures
                logger.error(
                    "plexijoin: failed to decrypt shared_key for connection %s: %s",
                    row.get("id"),
                    e,
                )
                # Surface as empty string so downstream code's None check
                # is unambiguous without hiding the failure.
                row["shared_key"] = None
        else:
            row["shared_key"] = None
        return row

    def create_connection(
        self,
        remote_instance_id: str,
        remote_url: str,
        shared_key: str,
        note: Optional[str],
        admin_id: int,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a new outbound federation connection."""
        remote_instance_id = cast(
            str,
            bound_text(remote_instance_id, "remote_instance_id", 128, required=True),
        )
        remote_url = cast(
            str, bound_text(remote_url, "remote_url", 2048, required=True)
        )
        # The admin create route does not run the /Join/request URL gate, and
        # the read serializers cannot redact URL userinfo. Refuse it here so a
        # credential can never be persisted and echoed to admins or logs.
        _reject_url_credentials(remote_url)
        shared_key = validate_shared_key(shared_key)
        note = bound_text(note, "note", 500)
        admin_id = bound_id(admin_id, "admin_id")
        now_ms = int(time.time() * 1000)
        encrypted_key = self._encrypt_key(shared_key)

        row_id = (
            self.db.table("plexijoin_connections")
            .insert(
                {
                    "remote_instance_id": remote_instance_id,
                    "remote_url": remote_url,
                    "shared_key_encrypted": encrypted_key,
                    "status": "pending",
                    "note": note,
                    "created_at": now_ms,
                    "created_by": admin_id,
                }
            )
            .execute()
        )

        connection = self.db.fetch_one(
            "SELECT * FROM plexijoin_connections WHERE id = ?",
            (row_id,),
        )

        if self.admin_logger:
            self.admin_logger.log_action(
                self.db,
                AdminLogEntry(
                    admin_id=admin_id,
                    action="plexijoin.create",
                    target_type="connection",
                    target_id=row_id,
                    details=f"Created connection to {remote_instance_id}",
                    ip_address=ip_address,
                    user_agent=user_agent,
                ),
            )

        return connection

    def delete_connection(
        self,
        connection_id: int,
        admin_id: int,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Disconnect and delete an outbound connection."""
        connection = self.get_connection(connection_id)
        if not connection:
            return False
        connection_id = bound_id(connection_id, "connection_id")

        self.db.execute(
            "DELETE FROM plexijoin_connections WHERE id = ?",
            (connection_id,),
        )

        if self.admin_logger:
            self.admin_logger.log_action(
                self.db,
                AdminLogEntry(
                    admin_id=admin_id,
                    action="plexijoin.delete",
                    target_type="connection",
                    target_id=connection_id,
                    details=f"Deleted connection to {connection['remote_instance_id']}",
                    ip_address=ip_address,
                    user_agent=user_agent,
                ),
            )

        return True

    async def test_connection(self, connection_id: int) -> Dict[str, Any]:
        """Test connectivity to a remote instance.

        A successful probe ACTIVATES the connection (pending -> active,
        broken -> active); a failure marks an active connection broken.
        The stored remote_url is SSRF-validated (https + public IP) before
        any outbound request is made.
        """
        connection = self.get_connection(connection_id)
        if not connection:
            return {"success": False, "error": "Connection not found"}

        try:
            hostname, resolved_ip = resolve_remote_target(connection["remote_url"])
            request_url, pin_headers, extensions = _pinned_target(
                f"{connection['remote_url'].rstrip('/')}/api/v1/health",
                hostname,
                resolved_ip,
            )
        except RemoteURLBlockedError as e:
            return {"success": False, "error": str(e)}

        try:
            client = _get_http_client(hostname)
            # Connect to the address the validator approved, not the
            # hostname: a rebinding remote must not be able to answer with
            # a different (internal) address for the actual request.
            # The health payload is informational: bound the read so a
            # hostile peer cannot stream an endless/bomb body into memory.
            status_code, remote_status = await _request_bounded(
                client,
                "GET",
                request_url,
                headers=pin_headers,
                extensions=extensions,
                timeout=_PLEXIJOIN_REQUEST_TIMEOUT_SECONDS,
                parse_json=True,
            )
            _count_http_send()
            is_reachable = status_code == 200

            if is_reachable and connection["status"] in ("pending", "broken"):
                self.activate_connection(connection_id)

            return {
                "success": is_reachable,
                "status_code": status_code,
                "remote_status": remote_status if is_reachable else None,
            }
        except Exception as e:
            if connection["status"] == "active":
                self.db.execute(
                    "UPDATE plexijoin_connections SET status = 'broken' WHERE id = ?",
                    (connection_id,),
                )

            return {"success": False, "error": str(e)}

    def activate_connection(self, connection_id: int) -> bool:
        """Transition a connection to ``active`` (idempotent).

        Called after a successful health probe or when an inbound join
        request from the remote instance is approved, so fresh/pending
        connections no longer dead-end in ``pending``.
        """
        connection_id = bound_id(connection_id, "connection_id")
        now_ms = int(time.time() * 1000)
        cursor = self.db.execute(
            """
            UPDATE plexijoin_connections
            SET status = 'active',
                connected_at = COALESCE(connected_at, ?),
                last_activity = ?
            WHERE id = ? AND status != 'active'
            """,
            (now_ms, now_ms, connection_id),
        )
        return getattr(cursor, "rowcount", 0) > 0

    # === Inbound Requests ===

    def list_requests(
        self,
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 50,
        *,
        before: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List inbound federation requests.

        ``before`` is an opt-in keyset cursor: the ``"<requested_at>:<id>"``
        pair of the last row a caller saw. It replaces the OFFSET walk with a
        single tuple-range seek on the ``(requested_at, id)`` index, so page
        depth does not change the cost. The OFFSET contract is untouched when
        it is None; both branches order by ``(requested_at, id)`` so a page
        boundary is deterministic even when several rows share a timestamp.
        """
        page, per_page = bound_pagination(page, per_page)
        where = ""
        params: List[Any] = []
        cursor = None
        if before is not None:
            cursor = _parse_keyset_cursor(before, "request")

        if status:
            where = " WHERE status = ?"
            params.append(status)

        # Count the rows directly. The old code wrapped the full
        # ``SELECT ... ORDER BY requested_at DESC`` page query in a derived
        # table, so every page paid for the same ordered scan twice just to
        # produce the total. The ORDER BY belongs on the page query only.
        total = self.db.fetch_one(
            "SELECT COUNT(*) AS total FROM plexijoin_inbound_requests" + where,
            params,
        )["total"]

        if cursor is not None:
            # Tuple comparison matches the ``(requested_at, id)`` index, so
            # the seek lands directly on the continuation point.
            query = (
                "SELECT * FROM plexijoin_inbound_requests"
                + (where + " AND " if where else " WHERE ")
                + "(requested_at, id) < (?, ?)"
                + " ORDER BY requested_at DESC, id DESC LIMIT ?"
            )
            requests = self.db.fetch_all(
                query, [*params, cursor[0], cursor[1], per_page]
            )
        else:
            query = (
                "SELECT * FROM plexijoin_inbound_requests"
                + where
                + " ORDER BY requested_at DESC, id DESC LIMIT ? OFFSET ?"
            )
            requests = self.db.fetch_all(
                query, [*params, per_page, (page - 1) * per_page]
            )

        return {
            "requests": requests,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    def submit_inbound_request(
        self,
        remote_instance_id: str,
        remote_url: str,
        requested_by: Optional[str] = None,
        note: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record an inbound federation join request from a remote instance.

        Called by the HMAC-authenticated inbound federation endpoint after
        the remote's signature has been verified against a known shared
        key. This is the ONLY production path that inserts into
        ``plexijoin_inbound_requests``.
        """
        remote_instance_id = cast(
            str,
            bound_text(remote_instance_id, "remote_instance_id", 128, required=True),
        )
        remote_url = cast(
            str, bound_text(remote_url, "remote_url", 2048, required=True)
        )
        requested_by = bound_text(requested_by, "requested_by", 128)
        note = bound_text(note, "note", 500)
        now_ms = int(time.time() * 1000)
        row_id = (
            self.db.table("plexijoin_inbound_requests")
            .insert(
                {
                    "remote_instance_id": remote_instance_id,
                    "remote_url": remote_url,
                    "requested_by": requested_by,
                    "note": note,
                    "status": "pending",
                    "requested_at": now_ms,
                }
            )
            .execute()
        )
        row = self.db.fetch_one(
            "SELECT * FROM plexijoin_inbound_requests WHERE id = ?", (row_id,)
        )
        logger.info(
            "plexijoin: recorded inbound join request %s from %s",
            row_id,
            remote_instance_id,
        )
        return row

    def approve_request(
        self,
        request_id: int,
        admin_id: int,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Approve an inbound federation request.

        The state transition is an ATOMIC conditional UPDATE
        (``WHERE id = ? AND status = 'pending'``); the rowcount decides
        success so two concurrent admins can never both win (previously
        the pending check was a separate SELECT followed by an
        unconditional UPDATE).
        """
        request = self._transition_request(
            request_id, "approved", admin_id, ip_address, user_agent
        )

        # Lifecycle: approving an inbound request activates any local
        # outbound connection to the same remote instance that is still
        # sitting in ``pending`` (the shared key was already exchanged —
        # the request was signed with it).
        try:
            conn = self.db.fetch_one(
                "SELECT id FROM plexijoin_connections WHERE remote_instance_id = ?",
                (request["remote_instance_id"],),
            )
            if conn:
                self.activate_connection(conn["id"])
        except Exception as e:  # pragma: no cover - defensive
            logger.debug("plexijoin: post-approve activation failed: %s", e)

        return request

    def deny_request(
        self,
        request_id: int,
        admin_id: int,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Deny an inbound federation request (atomic conditional update)."""
        return self._transition_request(
            request_id, "denied", admin_id, ip_address, user_agent
        )

    def _transition_request(
        self,
        request_id: int,
        new_status: str,
        admin_id: int,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> Dict[str, Any]:
        """Atomically move a pending inbound request to ``new_status``."""
        request_id = bound_id(request_id, "request_id")
        now_ms = int(time.time() * 1000)

        cursor = self.db.execute(
            """
            UPDATE plexijoin_inbound_requests
            SET status = ?, reviewed_at = ?, reviewed_by = ?
            WHERE id = ? AND status = 'pending'
            """,
            (new_status, now_ms, admin_id, request_id),
        )
        if getattr(cursor, "rowcount", 0) <= 0:
            # Distinguish "missing" from "already processed" for callers.
            existing = self.db.fetch_one(
                "SELECT status FROM plexijoin_inbound_requests WHERE id = ?",
                (request_id,),
            )
            if not existing:
                raise ValueError("Request not found")
            raise ValueError("Request already processed")

        request = self.db.fetch_one(
            "SELECT * FROM plexijoin_inbound_requests WHERE id = ?", (request_id,)
        )

        action = (
            "plexijoin.approve_request"
            if new_status == "approved"
            else "plexijoin.deny_request"
        )
        verb = "Approved" if new_status == "approved" else "Denied"

        if self.admin_logger:
            self.admin_logger.log_action(
                self.db,
                AdminLogEntry(
                    admin_id=admin_id,
                    action=action,
                    target_type="inbound_request",
                    target_id=request_id,
                    details=f"{verb} request from {request['remote_instance_id']}",
                    ip_address=ip_address,
                    user_agent=user_agent,
                ),
            )

        return request

    # === Status & Analytics ===

    def get_status_summary(self) -> Dict[str, Any]:
        """Get federation health summary.

        All four metrics are unconditional aggregates over the same three
        federation tables. Fetching them as four separate ``SELECT``s made
        every hit of ``GET /plexijoin/status`` pay four sequential database
        round trips. Resolve them in one statement with scalar subqueries:
        each subquery keeps the exact predicate of its former standalone
        query (including the 24-hour traffic window), so neither the values
        nor their types change. A scalar-subquery SELECT yields exactly one
        row even when every table is empty, preserving the old ``COUNT`` /
        ``COALESCE(SUM(...), 0)`` results on an empty store.
        """
        today_start = int(time.time() * 1000) - (24 * 60 * 60 * 1000)
        row = self.db.fetch_one(
            """SELECT
                 (SELECT COUNT(*) FROM plexijoin_connections
                  WHERE status = 'active') AS active_connections,
                 (SELECT COUNT(*) FROM plexijoin_connections
                  WHERE status = 'broken') AS broken_connections,
                 (SELECT COUNT(*) FROM plexijoin_inbound_requests
                  WHERE status = 'pending') AS pending_requests,
                 (SELECT COALESCE(SUM(message_count), 0) FROM plexijoin_traffic_log
                  WHERE recorded_at >= ?) AS messages_today""",
            (today_start,),
        )
        return {
            "active_connections": row["active_connections"],
            "broken_connections": row["broken_connections"],
            "pending_requests": row["pending_requests"],
            "messages_today": row["messages_today"],
        }

    def get_traffic_data(
        self,
        hours: int = 24,
    ) -> List[Dict[str, Any]]:
        """Get traffic data for the specified hours."""
        now_ms = int(time.time() * 1000)
        start_ms = now_ms - (hours * 60 * 60 * 1000)

        rows = self.db.fetch_all(
            """
            SELECT 
                direction,
                recorded_at,
                SUM(message_count) as message_count
            FROM plexijoin_traffic_log
            WHERE recorded_at >= ?
            GROUP BY direction, recorded_at
            ORDER BY recorded_at ASC
            """,
            (start_ms,),
        )

        return rows

    def record_traffic_batch(
        self,
        connection_ids: List[int],
        direction: str,
        message_count: int,
    ) -> int:
        """Record one forwarded op's traffic across many links in bounded writes.

        ``FederationArtifactBridge`` used to call ``record_traffic`` once per
        active federation link for every artifact op/event. Each call issued a
        traffic-log INSERT plus a connection UPDATE, so one op cost 2*N round
        trips for N peers. Group the ids into bounded chunks: the log rows go
        out through one ``execute_many`` per chunk and the counters move with a
        single ``UPDATE ... WHERE id IN (...)`` per chunk, keeping the parameter
        list capped well below any backend limit. The per-peer method remains
        for callers that only have one link.
        """
        ids: List[int] = []
        for value in connection_ids:
            try:
                ids.append(bound_id(value, "connection_id"))
            except HardeningViolation:
                continue
        if not ids:
            return 0
        direction = bound_direction(direction)
        message_count = bound_message_count(message_count)
        now_ms = int(time.time() * 1000)
        column = require_identifier(
            "messages_in" if direction == "inbound" else "messages_out", "column"
        )

        for start in range(0, len(ids), _TRAFFIC_BATCH_SIZE):
            chunk = ids[start : start + _TRAFFIC_BATCH_SIZE]
            self.db.execute_many(
                """
                INSERT INTO plexijoin_traffic_log
                (connection_id, direction, message_count, recorded_at)
                VALUES (?, ?, ?, ?)
                """,
                [(cid, direction, message_count, now_ms) for cid in chunk],
            )
            placeholders = ", ".join("?" for _ in chunk)
            self.db.execute(
                f"UPDATE plexijoin_connections SET {column} = {column} + ?, "
                f"last_activity = ? WHERE id IN ({placeholders})",
                (message_count, now_ms, *chunk),
            )
        return len(ids)

    def record_traffic(
        self,
        connection_id: int,
        direction: str,
        message_count: int,
    ) -> None:
        """Record traffic for a connection."""
        connection_id = bound_id(connection_id, "connection_id")
        direction = bound_direction(direction)
        message_count = bound_message_count(message_count)
        now_ms = int(time.time() * 1000)

        self.db.execute(
            """
            INSERT INTO plexijoin_traffic_log 
            (connection_id, direction, message_count, recorded_at)
            VALUES (?, ?, ?, ?)
            """,
            (connection_id, direction, message_count, now_ms),
        )

        if direction == "inbound":
            self.db.execute(
                "UPDATE plexijoin_connections SET messages_in = messages_in + ?, last_activity = ? WHERE id = ?",
                (message_count, now_ms, connection_id),
            )
        else:
            self.db.execute(
                "UPDATE plexijoin_connections SET messages_out = messages_out + ?, last_activity = ? WHERE id = ?",
                (message_count, now_ms, connection_id),
            )

    # === Outbound federation transport ===

    @staticmethod
    def generate_shared_key() -> str:
        """Generate a cryptographically secure shared key for a connection."""
        return validate_shared_key(secrets.token_urlsafe(32), require_strong=True)

    async def _post_signed(
        self,
        remote_url: str,
        shared_key: str,
        path: str,
        payload: Dict[str, Any],
        body_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """POST an HMAC-signed payload to the remote instance.

        Returns ``{"success": True, "status_code": ...}`` on a 2xx response,
        ``{"success": False, "error": ...}`` otherwise.
        """
        hostname, resolved_ip = resolve_remote_target(remote_url)
        request_url, pin_headers, extensions = _pinned_target(
            remote_url.rstrip("/") + path, hostname, resolved_ip
        )

        # The route may already hold the exact serialized envelope from its
        # byte-size gate. Reuse those bytes instead of serializing the large
        # payload again; direct callers without them keep the same default
        # json.dumps encoding.
        body = (
            body_bytes
            if body_bytes is not None
            else json.dumps(payload).encode("utf-8")
        )
        timestamp = str(int(time.time()))
        nonce = validate_nonce(secrets.token_urlsafe(24))
        headers = {
            **pin_headers,
            "content-type": "application/json",
            "x-plexijoin-timestamp": timestamp,
            "x-plexijoin-nonce": nonce,
        }
        if not shared_key:
            return {"success": False, "error": "Federation shared key is required"}
        headers["x-plexijoin-signature"] = _sign_payload(
            shared_key, body, timestamp, nonce
        )
        try:
            client = _get_http_client(hostname)
            # Only the status code is consumed, so never let the peer's body
            # be buffered/decoded: stream it and read at most the raw cap.
            status_code, _ = await _request_bounded(
                client,
                "POST",
                request_url,
                headers=headers,
                extensions=extensions,
                timeout=_PLEXIJOIN_REQUEST_TIMEOUT_SECONDS,
                content=body,
            )
            _count_http_send()
            ok = 200 <= status_code < 300
            return {
                "success": ok,
                "status_code": status_code,
                **({} if ok else {"error": f"remote returned {status_code}"}),
            }
        except RemoteURLBlockedError:
            raise
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def send_join_request(self, connection_id: int) -> Dict[str, Any]:
        """Send this instance's join request to the remote endpoint.

        The request is signed with the (pending) connection's shared key —
        the remote verifies the signature against the same key before
        key before recording the inbound request.
        """
        connection_id = bound_id(connection_id, "connection_id")
        connection = self.get_connection(connection_id)
        if not connection:
            return {"success": False, "error": "Connection not found"}

        try:
            from src.utils.common_utils.utils.licensing import get_instance_id

            local_instance_id = get_instance_id() or ""
        except Exception:  # pragma: no cover - licensing internals
            local_instance_id = ""

        payload = {
            "instance_id": local_instance_id or f"local-{connection['id']}",
            "remote_url": connection["remote_url"],
            "requested_by": str(connection.get("created_by") or ""),
            "note": connection.get("note"),
        }

        result = await self._post_signed(
            connection["remote_url"],
            connection.get("shared_key") or "",
            FEDERATION_JOIN_REQUEST_PATH,
            payload,
        )
        if not result.get("success"):
            logger.warning(
                "plexijoin: join request delivery to %s failed: %s",
                redact_url(connection["remote_url"]),
                result.get("error"),
            )
        return result

    async def send_message(
        self,
        connection_id: int,
        message_type: str,
        payload: Dict[str, Any],
        body_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Send a federated message over an ACTIVE connection and record traffic."""
        connection_id = bound_id(connection_id, "connection_id")
        if (
            body_bytes is None
            and isinstance(payload, dict)
            and ("room_id" in payload or "participants" in payload)
        ):
            # The route applied the same bound before serializing the envelope;
            # only re-derive when it did not hand us the serialized bytes.
            payload = validate_room_payload(payload)
        connection = self.get_connection(connection_id)
        if not connection:
            return {"success": False, "error": "Connection not found"}
        if connection["status"] != "active":
            return {
                "success": False,
                "error": f"Connection is {connection['status']}, not active",
            }

        envelope = {"message_type": message_type, "payload": payload}
        # Pass the shared bytes only when the caller supplied them: the common
        # direct-call path (and its 4-argument test doubles) stays unchanged.
        if body_bytes is None:
            result = await self._post_signed(
                connection["remote_url"],
                connection.get("shared_key") or "",
                FEDERATION_MESSAGE_PATH,
                envelope,
            )
        else:
            result = await self._post_signed(
                connection["remote_url"],
                connection.get("shared_key") or "",
                FEDERATION_MESSAGE_PATH,
                envelope,
                body_bytes=body_bytes,
            )
        # Feed the traffic counters on success so messages_today /
        # get_traffic_data reflect real federated messaging.
        if result.get("success"):
            self.record_traffic(connection_id, "outbound", 1)
        else:
            logger.warning(
                "plexijoin: federated message to connection %s failed: %s",
                connection_id,
                result.get("error"),
            )
        return result
