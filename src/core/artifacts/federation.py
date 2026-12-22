"""
Federation bridge for artifacts (PlexiJoin).

This module connects the local artifacts realtime fabric to the PlexiJoin
federation layer. When an artifact belongs to a server that has an active
federation link, live artifact operations (and artifact-level events) should be
forwarded to the connected remote instance(s) so the collaborative state can be
shared cross-instance.

We deliberately do NOT build a full cross-instance realtime transport here: the
external transport layer lives outside this repo. Instead this bridge provides
the integration HOOKS:

- it resolves the active federation connections for this instance (the
  ``plexijoin_connections`` table is instance-scoped with no per-server column,
  so an artifact's ops/events are forwarded to every active federation link
  regardless of its local server),
- it exposes pluggable forwarders ``forward_artifact_op`` and
  ``forward_artifact_event`` that call into an injectable transport callback,
  and
- it records the forwarded artifact traffic against the matching federation
  connections via ``PlexiJoinManager.record_traffic`` so federation accounting
  stays accurate.

The default transport logs the forwarding intent and records outbound traffic
accounting against the federation link; it does NOT ship bytes to the remote
instance. A deployment that wires up the real external transport calls
``set_federation_transport(...)`` so the actual bytes get shipped. When the
default transport is in use with active federation connections a one-time
warning is emitted to remind operators to register a real transport.

IMPORTANT (permissions): the bridge only FORWARDS ops/events. It never
auto-grants local permissions to remote participants. Remote participants are not
local users, so visibility of federated artifacts remains gated by the local
route/permission layer; this module does not relax any local access check.
"""

import concurrent.futures
import hashlib
import threading
import hmac as _hmac
import json
import secrets
import time
from typing import Any, Callable, Dict, List, Optional

import utils.logger as logger

from src.core.artifacts.repository import get_artifact
from src.core.plexijoin.manager import RemoteURLBlockedError, resolve_remote_target
from src.utils.security import DiscardingCookieJar, pinned_request_target
from src.core.webhooks.url_safety import redact_url

# Inbound route paths (relative to the remote instance's base URL) that receive
# forwarded artifact ops/events. Mirrors the route registered in
# ``src/api/routes/federation.py``.
FEDERATION_OP_PATH = "/api/v1/federation/artifact-op"
FEDERATION_EVENT_PATH = "/api/v1/federation/artifact-event"

# The response body of a federation delivery is never used: only the status
# code decides whether the op/event was accepted. A plain ``client.post()``
# makes httpx read -- and content-decode -- the whole body before returning, so
# a hostile or compromised peer could answer with an endless body or a
# gzip/br/zstd bomb and exhaust the delivering worker's memory even though the
# request timeout bounds each socket read. Real clients are driven through
# ``stream()`` instead and at most this many raw (still-encoded) bytes are
# drained: enough to release an ordinary keep-alive response, far too little to
# buffer a bomb. Anything larger is left unread and the connection is closed.
MAX_FEDERATION_RESPONSE_DRAIN_BYTES = 64 * 1024


# Signature of the injectable external transport callback.
#
# ``artifact_id`` - the artifact the op/event targets.
# ``payload``     - the op dict (for ops) or the artifact data dict (for events).
# ``actor_id``    - the local user id that produced the op (0 for system events).
# ``connection_ids`` - the resolved federation connection ids to forward to.
#
# The callback is expected to ship the payload to each remote instance. It must
# not raise; callers here already guard with try/except, but a well-behaved
# transport should swallow its own transient failures.
FederationTransport = Callable[[int, Dict[str, Any], int, List[int]], None]


_default_transport_warned = False


def _default_transport(
    artifact_id: int,
    payload: Dict[str, Any],
    actor_id: int,
    connection_ids: List[int],
) -> None:
    """Fallback transport (no PlexiJoin manager available): logs only.

    The bridge accounts for traffic separately via
    ``PlexiJoinManager.record_traffic`` in the calling method, not here.
    This fallback is only used when the bridge has no PlexiJoin manager to
    resolve connection URLs/secrets; the default transport otherwise ships
    bytes via :class:`HttpFederationTransport`.
    """
    global _default_transport_warned
    if not connection_ids:
        return
    if not _default_transport_warned:
        _default_transport_warned = True
        logger.warning(
            "FederationArtifactBridge: no PlexiJoin manager available — "
            "artifact ops are not being shipped to remote instances."
        )
    logger.info(
        "FederationArtifactBridge: forwarding artifact %s op from actor %s "
        "to %d federation connection(s): %s",
        artifact_id,
        actor_id,
        len(connection_ids),
        connection_ids,
    )


def _signature_material(
    body: bytes, timestamp: Optional[str] = None, nonce: Optional[str] = None
) -> bytes:
    """Build the signed federation envelope.

    The legacy body-only form remains available to callers of the primitive,
    while network transports always include freshness and uniqueness metadata.
    Envelope fields are encoded as UTF-8 rather than ASCII: identical bytes
    for the ASCII timestamp/nonce the transports actually emit, but a
    non-ASCII value no longer escapes as ``UnicodeEncodeError`` (the
    receiving side pins envelope fields to ASCII and rejects anything else).
    Mirrors the PlexiJoin manager signer. Non-string inputs are a
    programming error, reported as ``TypeError`` instead of a bare
    ``AttributeError`` from ``.encode``.
    """
    if timestamp is None or nonce is None:
        return body
    if not isinstance(timestamp, str) or not isinstance(nonce, str):
        raise TypeError("timestamp and nonce must be strings")
    return body + b"\n" + timestamp.encode("utf-8") + b"\n" + nonce.encode("utf-8")


def _sign_payload(
    shared_key: str,
    body: bytes,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> str:
    """HMAC-SHA256 signature over the federation envelope."""
    if not isinstance(shared_key, str):
        raise TypeError("shared_key must be a string")
    return _hmac.new(
        shared_key.encode("utf-8"),
        _signature_material(body, timestamp, nonce),
        hashlib.sha256,
    ).hexdigest()


def verify_payload_signature(
    shared_key: Optional[str],
    body: bytes,
    signature: Optional[str],
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> bool:
    """Constant-time verification of a federation payload signature."""
    if not isinstance(shared_key, str) or not shared_key:
        return False
    if not isinstance(signature, str) or not signature:
        return False
    # SECURITY: fail closed on non-ASCII envelope fields instead of raising.
    # ``hmac.compare_digest`` raises TypeError on non-ASCII str operands, so
    # a peer-controlled non-ASCII signature/timestamp/nonce must be rejected
    # here (mirrors the TURN credential fix) rather than escape as a crash.
    # This gate is also what keeps the signer's UTF-8 envelope encoding from
    # widening acceptance: only canonical ASCII envelopes verify.
    for envelope_field in (timestamp, nonce):
        if envelope_field is not None and (
            not isinstance(envelope_field, str) or not envelope_field.isascii()
        ):
            return False
    expected = _sign_payload(shared_key, body, timestamp, nonce)
    return _hmac.compare_digest(expected.encode("utf-8"), signature.encode("utf-8"))


class HttpFederationTransport:
    """Real cross-instance transport: ships artifact ops/events over HTTP(S).

    For each target connection the payload is signed with the connection's
    shared key (HMAC-SHA256) and POSTed to the remote instance's inbound
    federation endpoint. Delivery runs on a daemon thread so the live relay
    loop is never blocked, and transient failures are retried with a short
    backoff so a single hiccup does not drop collaborative traffic.

    This is the *shipped* default transport; deployments that need a custom
    transport (e.g. an internal message bus) can still override it via
    ``FederationArtifactBridge.set_federation_transport``.
    """

    def __init__(
        self,
        plexijoin_manager: Any,
        timeout: float = 5.0,
        max_retries: int = 2,
        max_workers: int = 16,
    ) -> None:
        self._plexijoin = plexijoin_manager
        self._timeout = timeout
        self._max_retries = max(0, int(max_retries))
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="plexijoin-artifact",
        )
        # One connection-pooled client per peer hostname is shared by every
        # federation POST to that peer (never across peers: see
        # ``_get_http_client``).
        # Building a fresh httpx.Client inside _post_with_retry made each
        # artifact op (and every retry) pay a new TCP + TLS handshake to the
        # peer, then discard the warm connection. httpx.Client is safe for
        # concurrent use, so construct it once under a lock and hand the same
        # instance to every fan-out worker. Per-request IP pinning still lives
        # in the request extensions, so a pooled client never pins one peer to
        # another peer's approved address.
        self._http_client: Any = None
        # Key of the client named by ``_http_client`` (compat handle for the
        # most recently used peer's client). The real cache is per-hostname:
        # see ``_get_http_client``.
        self._http_client_host = ""
        self._http_clients: Dict[str, Any] = {}
        self._http_client_lock = threading.Lock()
        self._client_constructions = 0

    @staticmethod
    def _peer_pool_key(hostname: Any) -> str:
        """Pool key for one peer: case- and trailing-dot-insensitive."""
        return str(hostname or "").lower().rstrip(".")

    def _get_http_client(self, hostname: Any = "") -> Any:
        """Return the pooled federation client for ``hostname``.

        One client (one connection pool) per peer hostname, never shared
        across peers. Federation requests are IP-pinned, so the URL httpx
        pools by is ``https://<pinned-ip>:443`` and the real peer survives
        only in the Host header and the ``sni_hostname`` extension.
        httpcore's pool keys connections by that URL origin alone
        (scheme/host/port) and applies SNI only when a connection is first
        opened, so a single shared client could hand peer B's signed
        envelope a warm TLS connection opened (and certificate-checked)
        for peer A whenever both names resolve to the same address. The
        no-argument form builds the default-host client for callers/tests
        that do not name a peer. ``_http_clients`` is created lazily via
        ``getattr`` so bare ``__new__`` stubs that only set
        ``_http_client``/``_http_client_lock`` keep working.
        """
        clients = getattr(self, "_http_clients", None)
        if clients is None:
            clients = {}
            self._http_clients = clients
        key = self._peer_pool_key(hostname)
        client = clients.get(key)
        if client is not None:
            self._http_client = client
            self._http_client_host = key
            return client
        with self._http_client_lock:
            client = clients.get(key)
            if client is None:
                import httpx

                # Same transport flags the per-call client had: no env
                # proxy (the SSRF gate pinned the address) and no automatic
                # redirects (never leave the vetted peer).
                client = httpx.Client(
                    timeout=self._timeout,
                    trust_env=False,
                    follow_redirects=False,
                    # Pooled across peers at pinned IPs: never store or
                    # replay a peer's Set-Cookie to another peer/vhost.
                    cookies=DiscardingCookieJar(),
                )
                clients[key] = client
                self._client_constructions += 1
            self._http_client = client
            self._http_client_host = key
        return client

    def _drop_http_client(self, hostname: Any = None) -> None:
        """Fail-closed reconnect: retire one peer's client after a transport error.

        A failed POST may leave that peer's pooled handle unusable. Drop it
        (only that peer's entry -- other peers' clients stay valid) so the
        retry (or the next artifact op for that peer) builds a fresh client
        instead of reusing a dead socket. Closing is best effort and never
        masks the error that triggered the reset. With no hostname, drops
        the most recently used peer's client.
        """
        clients = getattr(self, "_http_clients", None)
        if clients is None:
            clients = {}
            self._http_clients = clients
        key = (
            self._peer_pool_key(getattr(self, "_http_client_host", ""))
            if hostname is None
            else self._peer_pool_key(hostname)
        )
        with self._http_client_lock:
            client = clients.pop(key, None)
            if client is None and self._http_client is not None:
                # A stub/compat handle not (yet) in the dict.
                client = self._http_client
            if getattr(self, "_http_client", None) is client:
                self._http_client = None
        if client is not None:
            try:
                client.close()
            except Exception:
                logger.debug("Federation HTTP client close failed during reset")

    def _connection(self, conn_id: int) -> Optional[Dict[str, Any]]:
        try:
            return self._plexijoin.get_connection(int(conn_id))
        except Exception:  # pragma: no cover - defensive
            return None

    def _connections(self, connection_ids: List[int]) -> Dict[int, Dict[str, Any]]:
        """Resolve every fan-out target in one bounded bulk read.

        The shipped ``PlexiJoinManager`` exposes ``get_connections_bulk`` (one
        bounded ``IN`` query per chunk). Managers that predate it keep the
        original per-id path, so alternate/embedded deployments behave exactly
        as before. An unexpected bulk result or a failing bulk method degrades
        to the per-id fallback rather than dropping the delivery.
        """
        bulk = getattr(self._plexijoin, "get_connections_bulk", None)
        if callable(bulk):
            try:
                resolved = bulk(connection_ids) or {}
                if isinstance(resolved, dict):
                    return {int(cid): conn for cid, conn in resolved.items()}
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug(f"federation bulk connection lookup failed: {exc}")
        fallback: Dict[int, Dict[str, Any]] = {}
        for cid in connection_ids or []:
            conn = self._connection(cid)
            if conn is not None:
                fallback[int(cid)] = conn
        return fallback

    def __call__(
        self,
        artifact_id: int,
        payload: Dict[str, Any],
        actor_id: int,
        connection_ids: List[int],
    ) -> None:
        path = FEDERATION_EVENT_PATH if "event_type" in payload else FEDERATION_OP_PATH
        # Resolve the whole link set once. The old per-id get_connection() loop
        # was a DB N+1 across the artifact fan-out (one SELECT per peer).
        connections = self._connections(connection_ids)
        for conn_id in connection_ids:
            conn = connections.get(int(conn_id))
            if not conn:
                continue
            remote_url = conn.get("remote_url")
            if not remote_url:
                continue
            shared_key = conn.get("shared_key")
            if not shared_key:
                logger.error(
                    "FederationArtifactBridge: refusing unsigned delivery for connection %s",
                    conn_id,
                )
                continue
            self._executor.submit(
                self._post_with_retry,
                remote_url,
                shared_key,
                payload,
                path,
            )

    @staticmethod
    def _post_bounded(
        client: Any,
        request_url: str,
        body: bytes,
        headers: Dict[str, str],
        extensions: Dict[str, Any],
        timeout: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> int:
        """Issue one POST and return only the status code.

        The body is never materialised: streaming clients are driven through
        ``stream()`` and at most :data:`MAX_FEDERATION_RESPONSE_DRAIN_BYTES` raw
        bytes are read. The raw stream is used deliberately so the content
        decoder never runs on a peer-chosen gzip/br/zstd bomb. Minimal test
        doubles that expose only ``post`` keep the buffered call shape.

        The drain also honours a TOTAL deadline (``timeout`` from ``clock``):
        httpx's timeout is per socket read, so a peer trickling bytes just
        inside it could otherwise keep a delivery worker busy for days.
        ``clock`` is injectable so the deadline is testable without sleeping.
        """
        stream: Any = getattr(client, "stream", None)
        if not callable(stream):
            response = client.post(
                request_url,
                content=body,
                headers=headers,
                extensions=extensions,
                timeout=timeout,
            )
            return int(response.status_code)

        deadline = clock() + timeout
        stream_call: Any = stream
        with stream_call(
            "POST",
            request_url,
            content=body,
            headers=headers,
            extensions=extensions,
            timeout=timeout,
        ) as response:
            drained = 0
            try:
                for chunk in response.iter_raw():
                    drained += len(chunk)
                    if drained > MAX_FEDERATION_RESPONSE_DRAIN_BYTES:
                        break
                    if clock() >= deadline:
                        logger.debug(
                            "Federation response drain exceeded %.1fs; closing body",
                            timeout,
                        )
                        break
            except Exception:
                # A broken drain must not mask the status already received;
                # the context manager closes the response anyway.
                logger.debug("Could not drain federation response body", exc_info=True)
            return int(response.status_code)

    def _post_with_retry(
        self,
        remote_url: str,
        shared_key: Optional[str],
        payload: Dict[str, Any],
        path: str,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        if not shared_key:
            logger.error(
                "FederationArtifactBridge: refusing unsigned delivery to %s",
                redact_url(remote_url),
            )
            return
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24)
        headers = {
            "content-type": "application/json",
            "x-plexijoin-timestamp": timestamp,
            "x-plexijoin-nonce": nonce,
        }
        headers["x-plexijoin-signature"] = _sign_payload(
            shared_key, body, timestamp, nonce
        )
        url = remote_url.rstrip("/") + path

        # SSRF validation has to hand back the address it approved. This
        # transport used to POST to ``remote_url`` as stored, so httpx resolved
        # the name a second time and a rebinding peer could pass the check as a
        # public address and then answer with a loopback/private one for the
        # actual delivery -- the same gap the PlexiJoin manager and the webhook
        # deliverer had. Connections are admin-created but their URLs can come
        # from an inbound join request that an admin approved, so they are not
        # trusted here.
        try:
            hostname, resolved_ip = resolve_remote_target(url)
            request_url, pin_headers, extensions = pinned_request_target(
                url, hostname, resolved_ip
            )
        except (RemoteURLBlockedError, ValueError) as e:
            logger.warning(
                "FederationArtifactBridge: refusing delivery to %s: %s",
                redact_url(remote_url),
                e,
            )
            return
        headers.update(pin_headers)

        for attempt in range(self._max_retries + 1):
            try:
                # The SSRF gate pinned this connection to the approved IP.
                # With trust_env enabled httpx would instead send the pinned
                # request to HTTP_PROXY/HTTPS_PROXY — an authority the gate
                # never vetted — and automatic redirects could reconnect to
                # another unvetted authority. Stay on the pinned address.
                client = self._get_http_client(hostname)
                status_code = self._post_bounded(
                    client,
                    request_url,
                    body,
                    headers,
                    extensions,
                    self._timeout,
                )
                # A peer that answers 4xx/5xx did not receive the op either.
                # This loop used to return on *any* response, so a rejection
                # was reported as delivery and the retries never fired.
                if 200 <= status_code < 300:
                    return
                logger.warning(
                    "FederationArtifactBridge: %s answered %s for %s",
                    redact_url(remote_url),
                    status_code,
                    path,
                )
            except Exception as e:  # pragma: no cover - network failure
                # Fail closed: a transport error may have poisoned the pooled
                # handle. Retire it so the retry reconnects with a fresh
                # client instead of reusing a possibly dead socket.
                self._drop_http_client(hostname)
                logger.warning(
                    "FederationArtifactBridge: transport POST to %s failed: %s",
                    redact_url(remote_url),
                    e,
                )
            if attempt < self._max_retries:
                time.sleep(0.4 * (attempt + 1))

        logger.error(
            "FederationArtifactBridge: giving up on %s after %s attempts",
            redact_url(remote_url),
            self._max_retries + 1,
        )


class FederationArtifactBridge:
    """Bridge between the artifact realtime fabric and PlexiJoin federation."""

    def __init__(self, db, plexijoin_manager) -> None:
        """
        Initialize the federation bridge.

        Args:
            db: Database instance (used to resolve an artifact's server_id).
            plexijoin_manager: A ``PlexiJoinManager`` instance used to look up
                federation connections and to record forwarded traffic.
        """
        self._db = db
        self._plexijoin = plexijoin_manager
        # Ship a real transport by default: when a PlexiJoin manager is
        # available the bridge delivers bytes over HTTP(S) to each remote
        # instance; otherwise it falls back to the log-only transport.
        if plexijoin_manager is not None:
            self._transport: FederationTransport = HttpFederationTransport(
                plexijoin_manager
            )
        else:
            self._transport: FederationTransport = _default_transport

    def set_federation_transport(self, transport: FederationTransport) -> None:
        """Inject the external transport used to deliver payloads remotely.

        The supplied callable replaces the default transport. The default
        transport is already functional (it accounts for traffic and logs), so
        calling this is only necessary when a real cross-instance transport
        exists in the deployment.
        """
        if not callable(transport):
            raise TypeError("federation transport must be callable")
        self._transport = transport
        logger.info("FederationArtifactBridge: external transport registered")

    # === Internal helpers ===

    def _resolve_server_id(self, artifact_id: int) -> Optional[int]:
        """Resolve the owning server_id for an artifact, or ``None``.

        Returns ``None`` when the artifact does not exist or has no owning
        server (server-scoped artifacts cannot be federated by server).
        """
        if self._db is None or artifact_id is None:
            return None
        try:
            artifact = get_artifact(self._db, artifact_id)
        except Exception as e:  # pragma: no cover - defensive DB read
            logger.debug(
                "FederationArtifactBridge: failed to resolve artifact %s: %s",
                artifact_id,
                e,
            )
            return None
        if artifact is None:
            return None
        server_id = getattr(artifact, "server_id", None)
        return int(server_id) if server_id is not None else None

    def _resolve_connection_ids(self, server_id: Optional[int]) -> List[int]:
        """Return the active federation connection ids for this instance.

        ``plexijoin_connections`` is instance-scoped (there is no per-server
        column), so an artifact's ops/events are forwarded to every active
        federation link regardless of its local server.
        """
        if self._plexijoin is None:
            return []
        try:
            result = self._plexijoin.list_connections(status="active")
        except Exception as e:  # pragma: no cover - defensive
            logger.debug("FederationArtifactBridge: failed to list connections: %s", e)
            return []
        if not isinstance(result, dict):
            logger.debug("FederationArtifactBridge: list_connections returned non-dict")
            return []
        connections = result.get("connections")
        if not isinstance(connections, list):
            return []
        matched: List[int] = []
        for conn in connections:
            conn_id = conn.get("id")
            if conn_id is None:
                continue
            try:
                matched.append(int(conn_id))
            except (TypeError, ValueError):
                continue
        return matched

    def _account_traffic(self, connection_ids: List[int], count: int) -> None:
        """Record forwarded artifact traffic against each federation link."""
        if self._plexijoin is None or not connection_ids:
            return
        # One bounded batched write instead of two statements per federation
        # peer. Managers without the batch method keep the per-link fallback.
        batch = getattr(self._plexijoin, "record_traffic_batch", None)
        if callable(batch):
            try:
                batch(connection_ids, "outbound", count)
            except Exception as e:  # pragma: no cover - defensive
                logger.debug(
                    "FederationArtifactBridge: batched traffic accounting failed: %s",
                    e,
                )
            return
        for conn_id in connection_ids:
            try:
                self._plexijoin.record_traffic(
                    connection_id=conn_id,
                    direction="outbound",
                    message_count=count,
                )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug(
                    "FederationArtifactBridge: failed to record traffic for "
                    "connection %s: %s",
                    conn_id,
                    e,
                )

    # === Public forwarding API ===

    def forward_artifact_op(
        self,
        artifact_id: int,
        op: Dict[str, Any],
        actor_id: int,
        server_id: Optional[int] = None,
    ) -> int:
        """Forward a live artifact op to the federation links for its server.

        Resolves the artifact's server, finds the active federation connection(s)
        for that server, records the outbound traffic, and invokes the injected
        transport. Returns the number of connections the op was forwarded to.

        ``server_id`` is an optional shortcut: callers that already hold the
        artifact (the WebSocket relay resolves it for its access checks) pass
        the owning server so the bridge does not re-read and re-parse the whole
        artifact row -- including its payload/summary JSON blobs -- on every
        forwarded op. When it is omitted the server is resolved from the id as
        before.

        The bridge only forwards; it never grants the remote participant any
        local permission.
        """
        if server_id is None:
            server_id = self._resolve_server_id(artifact_id)
        if server_id is None:
            # Artifact does not exist locally (or is not server-scoped), so
            # there is nothing valid to forward for it. Forwarding an op for
            # a nonexistent artifact to every active link would only push
            # garbage to remote instances.
            return 0
        connection_ids = self._resolve_connection_ids(server_id)
        if not connection_ids:
            return 0
        payload: Dict[str, Any] = {
            "artifact_id": int(artifact_id),
            "op": op,
            "actor_id": int(actor_id) if actor_id is not None else 0,
        }
        self._account_traffic(connection_ids, 1)
        try:
            self._transport(
                int(artifact_id),
                payload,
                int(actor_id) if actor_id is not None else 0,
                connection_ids,
            )
        except Exception as e:  # pragma: no cover - defensive
            logger.debug(
                "FederationArtifactBridge: transport raised for artifact %s: %s",
                artifact_id,
                e,
            )
        return len(connection_ids)

    def forward_artifact_event(
        self,
        event_type: str,
        artifact: Any,
    ) -> int:
        """Forward an artifact-level event (create/update/delete) to federation.

        ``artifact`` is an ``Artifact`` dataclass or a dict carrying at least an
        ``id`` and optionally a ``server_id``. Returns the number of connections
        the event was forwarded to.

        Like ``forward_artifact_op``, this only forwards; it never auto-grants
        local permissions to remote participants.
        """
        if artifact is None:
            return 0
        artifact_id = getattr(artifact, "id", None)
        if artifact_id is None and isinstance(artifact, dict):
            artifact_id = artifact.get("id")
        if artifact_id is None:
            return 0

        server_id = getattr(artifact, "server_id", None)
        if server_id is None and isinstance(artifact, dict):
            server_id = artifact.get("server_id")

        if server_id is None:
            server_id = self._resolve_server_id(int(artifact_id))

        connection_ids = self._resolve_connection_ids(
            int(server_id) if server_id is not None else None
        )
        if not connection_ids:
            return 0

        if isinstance(artifact, dict):
            artifact_data: Dict[str, Any] = dict(artifact)
        else:
            artifact_data = {
                "id": getattr(artifact, "id", None),
                "artifact_type": getattr(artifact, "artifact_type", None),
                "title": getattr(artifact, "title", None),
                "status": getattr(artifact, "status", None),
                "server_id": getattr(artifact, "server_id", None),
                "author_id": getattr(artifact, "author_id", None),
            }

        payload = {
            "event_type": event_type,
            "artifact": artifact_data,
        }
        self._account_traffic(connection_ids, 1)
        try:
            self._transport(
                int(artifact_id),
                payload,
                0,
                connection_ids,
            )
        except Exception as e:  # pragma: no cover - defensive
            logger.debug(
                "FederationArtifactBridge: transport raised for event %s: %s",
                event_type,
                e,
            )
        return len(connection_ids)

    # === Visibility / capability ===

    def get_federated_artifact_visibility(self, server_id: Optional[int]) -> bool:
        """Whether an artifact on ``server_id`` is shareable cross-instance.

        An artifact is shareable when there is at least one active federation
        connection for the server. This is a visibility hint only; it does not
        grant remote participants any local permission.
        """
        if server_id is None:
            return False
        connection_ids = self._resolve_connection_ids(int(server_id))
        return bool(connection_ids)


_bridge: Optional[FederationArtifactBridge] = None


def set_artifact_federation_bridge(bridge: FederationArtifactBridge) -> None:
    """Register the process-wide federation bridge for the WS artifact layer."""
    global _bridge
    _bridge = bridge
    logger.info("FederationArtifactBridge: attached to WS artifact layer")


def get_artifact_federation_bridge() -> Optional[FederationArtifactBridge]:
    """Return the process-wide federation bridge, if attached."""
    return _bridge
