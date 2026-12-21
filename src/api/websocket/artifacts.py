"""
Artifacts real-time fabric - Subscriber registry and relay helpers.

This module is the real-time foundation for collaborative artifacts
(live whiteboards, shared code editors, and similar canvases). It keeps an
in-memory registry of which users are subscribed to which artifact, and
provides async helpers to:

- relay a realtime ``ARTIFACT_OP`` delta to all other subscribers of an
  artifact (the caller persists if needed; this module only relays), and
- emit an ``ARTIFACT_SYNC`` full snapshot to a single connection (used to
  bootstrap late joiners).

The dispatcher import is deferred to call time (via TYPE_CHECKING) to avoid a
circular import between this module and ``dispatcher.py``.
"""

from typing import Dict, Optional, Set, TYPE_CHECKING
import asyncio
import json
import threading

import utils.logger as logger
from src.core.events.snowflakes import stringify_snowflake_ids

from src.api.websocket.boundaries import subscription_allowed
from src.api.websocket.subscription_index import SubscriptionIndex
from src.api.websocket.opcodes import GatewayOpcode
from src.api.websocket.connection import Connection
from src.api.websocket.session import SessionManager

if TYPE_CHECKING:
    from src.api.websocket.dispatcher import GatewayDispatcher


class ArtifactSubscriptionRegistry:
    """In-memory registry mapping artifact_id -> set of subscribed user_ids."""

    def __init__(self) -> None:
        self._subs: Dict[int, Set[int]] = {}
        # Track subscriptions by connection as well as user. A user may have
        # multiple tabs, and disconnecting one tab must not revive or remove
        # subscriptions belonging to another tab.
        self._connection_subs: Dict[str, Set[int]] = {}
        self._connection_users: Dict[str, int] = {}
        # (user_id, artifact_id) -> number of that user's connections holding
        # the subscription. O(1) "last tab" check; replaces a full scan of
        # _connection_subs on every unsubscribe.
        self._index = SubscriptionIndex()
        self._lock = threading.Lock()

    def connection_count(self, user_id: int, artifact_id: int) -> int:
        """Number of ``user_id``'s connections subscribed to ``artifact_id``."""
        with self._lock:
            return self._index.count(user_id, artifact_id)

    def subscribe(
        self, user_id: int, artifact_id: int, connection_id: Optional[str] = None
    ) -> bool:
        """Subscribe a user/connection to an artifact.

        Returns False (and does nothing) when the connection is already at its
        subscription cap and this is a new artifact. Re-subscribing to an
        already-held artifact is always allowed.
        """
        with self._lock:
            uid = int(user_id)
            held = (
                self._connection_subs.get(connection_id, set())
                if connection_id
                else set()
            )
            if connection_id and not subscription_allowed(len(held), artifact_id, held):
                return False
            self._subs.setdefault(artifact_id, set()).add(uid)
            if connection_id:
                previous_user = self._connection_users.get(connection_id)
                already_held = artifact_id in held
                if previous_user is not None and previous_user != uid and already_held:
                    # Defensive: a connection id should belong to one user, but
                    # if it is rebound, move the hold in the index too.
                    self._index.discard(previous_user, artifact_id)
                    self._index.add(uid, artifact_id)
                elif not already_held:
                    self._index.add(uid, artifact_id)
                self._connection_subs.setdefault(connection_id, set()).add(artifact_id)
                self._connection_users[connection_id] = uid
                self._index.add_connection(uid, connection_id)
        return True

    def unsubscribe(
        self, user_id: int, artifact_id: int, connection_id: Optional[str] = None
    ) -> None:
        """Unsubscribe a user/connection from an artifact.

        Multi-tab safe: when ``connection_id`` is given, only that
        connection's subscription is removed. The user is dropped from the
        global ``_subs`` set only when no remaining connection by the same
        user is still subscribed to the artifact, so one tab unsubscribing
        (or closing its artifact panel) cannot silence relays to the user's
        other tabs.
        """
        with self._lock:
            uid = int(user_id)
            if connection_id:
                artifacts = self._connection_subs.get(connection_id)
                if artifacts is not None and artifact_id in artifacts:
                    artifacts.discard(artifact_id)
                    self._index.discard(uid, artifact_id)
                    if not artifacts:
                        self._connection_subs.pop(connection_id, None)
                        self._connection_users.pop(connection_id, None)
                        self._index.discard_connection(uid, connection_id)
            # Indexed O(1) lookup replaces the former O(all connections) scan.
            still_subscribed = (
                bool(connection_id) and self._index.count(uid, artifact_id) > 0
            )
            if not still_subscribed:
                subs = self._subs.get(artifact_id)
                if subs is not None:
                    subs.discard(uid)
                    if not subs:
                        self._subs.pop(artifact_id, None)

    def get_subscribers(self, artifact_id: int) -> Set[int]:
        """Return the set of subscribed user_ids for an artifact (copy)."""
        with self._lock:
            return set(self._subs.get(artifact_id, set()))

    def get_connection_subscriptions(self, connection_id: str) -> Set[int]:
        """Artifact ids currently held by one connection (copy).

        Exposed so a gateway handler can re-authorize *every* live
        subscription on each op instead of trusting the decision made once at
        subscribe time.
        """
        if not connection_id:
            return set()
        with self._lock:
            return set(self._connection_subs.get(connection_id, set()))

    def unsubscribe_all(self, user_id: int) -> None:
        """Remove a user from every artifact subscription."""
        with self._lock:
            # Only this user's connections are visited (indexed), not every
            # connection held by the process.
            connection_ids = self._index.drop_user(user_id)
            for artifact_id in list(self._subs):
                subs = self._subs[artifact_id]
                subs.discard(user_id)
                if not subs:
                    self._subs.pop(artifact_id, None)
            for connection_id in connection_ids:
                self._connection_subs.pop(connection_id, None)
                self._connection_users.pop(connection_id, None)

    def unsubscribe_connection(
        self, connection_id: str, user_id: Optional[int] = None
    ) -> None:
        """Remove exactly one connection's subscriptions on WebSocket close."""
        with self._lock:
            artifact_ids = self._connection_subs.pop(connection_id, set())
            tracked_user_id = self._connection_users.pop(connection_id, None)
            effective_user_id = user_id if user_id is not None else tracked_user_id
            if effective_user_id is not None:
                self._index.discard_connection(int(effective_user_id), connection_id)
            for artifact_id in artifact_ids:
                if effective_user_id is not None:
                    euid = int(effective_user_id)
                    self._index.discard(euid, artifact_id)
                    still_subscribed = self._index.count(euid, artifact_id) > 0
                else:
                    euid = None
                    still_subscribed = False
                subs = self._subs.get(artifact_id)
                if subs is None:
                    continue
                if euid is not None and not still_subscribed:
                    subs.discard(euid)
                if not subs:
                    self._subs.pop(artifact_id, None)


_artifact_subscription_registry = ArtifactSubscriptionRegistry()

# L36: artifact payloads can reach ~1 MB (sum workbooks, whiteboards). Shipping
# the FULL payload to every late joiner turns N joins into N x 1 MB gateway
# frames. Payloads above this cap are omitted from the sync frame and the
# client is told to fetch the artifact body over REST instead; the persisted
# ops replay still delivers recent deltas, so no history is lost.
_MAX_SNAPSHOT_PAYLOAD_BYTES = 256 * 1024

# Maximum container nesting accepted in a snapshot payload. Mirrors the
# request-body ceiling in ``src/api/json_depth_guard.py`` (64, far above any
# real artifact document): the C JSON encoder tolerates far deeper nesting
# than the recursive Python walkers downstream (``stringify_snowflake_ids``
# in the send path), so relying on the encoder's ``RecursionError`` alone
# let a deep list/tuple payload through the cap and then blew up the send.
_MAX_SNAPSHOT_PAYLOAD_DEPTH = 64

# Aggregate ceiling for the ops replayed to a late joiner. Each op is bounded
# individually (``MAX_OP_PAYLOAD_BYTES``) and the list in count
# (``MAX_OP_BATCH``), but 500 x 256 KiB is still ~128 MB in ONE frame: a
# per-op cap says nothing about their sum. The ops go through the same
# bounded pre-encoding walk as the snapshot; only the longest fitting prefix
# is shipped and the client resumes the rest from its advanced ``base_seq``
# on a later subscribe.
_MAX_SYNC_OPS_BYTES = 256 * 1024


def _encoded_int_chars(value: int) -> int:
    """Cheap upper bound on the decimal characters written for *value*.

    ``json.dumps`` emits ``len(str(value))`` digits (plus a sign). Since
    ``log10(2) = 0.30103``, ``digits <= bits * 30103 // 100000 + 1``; the
    bound is O(1) even for an int too large to stringify under the
    interpreter's digit limit.
    """
    return (value.bit_length() * 30103) // 100000 + 1 + (1 if value < 0 else 0)


def _payload_units(payload: object, budget: int) -> Optional[int]:
    """Return the bounded-walk unit count for *payload*, or None past *budget*.

    One walk enforces every shape dimension: nesting depth, expanded node
    count (total object keys + array items), string characters (keys
    included) and, through those, an aggregate byte budget. Every visited
    node and every string character contributes at least one byte to the
    JSON encoding (quotes, separators and escapes only add more), so a
    payload that trips the node/text budget would also be rejected by an
    equivalent byte cap -- checking it here merely bounds the work done
    *before* the encoding is materialised.

    Expanded occurrences are counted, not unique objects: ``json.dumps``
    encodes a shared (DAG-shaped) subtree once per reference, so it must be
    counted once per reference here too. The walk stops the moment the
    budget is exceeded, which is what keeps such a payload from expanding
    exponentially; a cycle is likewise cut off by the depth and budget
    checks instead of looping forever.

    The returned count is a lower bound on the encoded size of *payload*
    (each counted unit is at least one byte), so callers can subtract it
    from a shared budget to bound a sequence of payloads.
    """
    nodes = 0
    text = 0
    stack: list[tuple[object, int]] = [(payload, 1)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if depth > _MAX_SNAPSHOT_PAYLOAD_DEPTH and isinstance(
            node, (dict, list, tuple)
        ):
            return None
        remaining = budget - nodes - text
        if isinstance(node, dict):
            # Every entry costs at least one more node in the encoding, so a
            # container wider than the remaining budget cannot fit. Checking
            # before pushing also keeps the work stack bounded.
            if len(node) > remaining:
                return None
            for key, child in node.items():
                if isinstance(key, str):
                    text += len(key)
                elif isinstance(key, int) and not isinstance(key, bool):
                    text += _encoded_int_chars(key)
                stack.append((child, depth + 1))
        elif isinstance(node, (list, tuple)):
            if len(node) > remaining:
                return None
            stack.extend((child, depth + 1) for child in node)
        elif isinstance(node, str):
            text += len(node)
        elif isinstance(node, int) and not isinstance(node, bool):
            # A shared DAG of huge ints is stopped here instead of being
            # written out in full by the encoder below.
            text += _encoded_int_chars(node)
        if nodes + text > budget:
            return None
    return nodes + text


def _snapshot_payload_exceeds_budget(payload: Dict[str, object]) -> bool:
    """Iteratively report whether *payload* cannot fit the snapshot caps.

    Thin wrapper over :func:`_payload_units` pinned to
    :data:`_MAX_SNAPSHOT_PAYLOAD_BYTES`; see that helper for the shape
    dimensions it enforces.
    """
    return _payload_units(payload, _MAX_SNAPSHOT_PAYLOAD_BYTES) is None


def cap_snapshot_payload(payload: Dict[str, object]) -> tuple:
    """Return ``(snapshot, truncated)`` for a late-join sync frame.

    ``truncated`` is True when the payload exceeds
    :data:`_MAX_SNAPSHOT_PAYLOAD_BYTES`; the returned snapshot is then empty
    and the caller flags the frame so the client fetches the body over REST.
    A non-dict payload (defensive) is treated as oversized.
    """
    if not isinstance(payload, dict):
        return {}, True
    # SECURITY: bound the shape (depth, expanded nodes, string characters and
    # so the aggregate byte budget) BEFORE measuring the byte size. Measuring
    # with ``json.dumps`` first expanded every reference of a shared
    # (DAG-shaped) subtree -- the exact shape the depth walk exists to guard --
    # so a few dozen levels of aliasing hung the gateway before the size could
    # even be compared. The walk stops at the byte budget, after which the
    # encoding below is bounded by construction.
    if _snapshot_payload_exceeds_budget(payload):
        return {}, True
    try:
        # SECURITY: ``allow_nan=False`` makes NaN/Infinity fail closed here
        # instead of passing the size check and being emitted as invalid
        # JSON by the send path, and ``RecursionError`` (pathologically deep
        # nesting in the C encoder) is treated like every other
        # unserializable payload -- omitted/flagged, never an escape past
        # this fail-closed handler (mirrors ``fetch_snapshot`` and
        # ``verify_manifest_detailed``).
        size = len(
            json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        )
    except (TypeError, ValueError, RecursionError):
        return {}, True
    if size > _MAX_SNAPSHOT_PAYLOAD_BYTES:
        return {}, True
    return payload, False


def cap_sync_ops(ops: object) -> list:
    """Return the longest prefix of *ops* that fits the aggregate budget.

    A per-op cap and a count cap still let ``MAX_OP_BATCH`` near-ceiling ops
    sum to ~128 MB in one late-join frame. Walk each op with the same
    bounded pre-encoding walk as the snapshot and stop at the first one that
    does not fit the remaining :data:`_MAX_SYNC_OPS_BYTES`, so both the frame
    and the recursive id-stringify walk that builds it stay bounded.

    The prefix is kept in order: the replayed seq chain stays contiguous
    from the client's ``base_seq``, and the dropped tail is re-requested by
    a later subscribe with the advanced ``base_seq``. Non-list input
    (defensive) yields an empty list.
    """
    if not isinstance(ops, (list, tuple)):
        return []
    # One unit is reserved for the ops array itself so the whole kept list
    # still fits one budget walk.
    remaining = _MAX_SYNC_OPS_BYTES - 1
    kept: list = []
    for op in ops:
        units = _payload_units(op, remaining)
        if units is None:
            break
        kept.append(op)
        remaining -= units
    return kept


def get_artifact_subscription_registry() -> ArtifactSubscriptionRegistry:
    """Return the process-wide artifact subscription registry."""
    return _artifact_subscription_registry


def prune_unauthorized_subscriptions(
    registry: ArtifactSubscriptionRegistry,
    connection_id: str,
    user_id: int,
    is_authorized,
) -> list:
    """Drop this connection's subscriptions that fail ``is_authorized``.

    A subscription is a routing hint, not a durable capability: a role or
    conversation grant can be revoked while the socket stays open. Callers
    invoke this on *every* artifact opcode so permission changes take effect
    on the next op rather than at connect/subscribe time. ``is_authorized`` is
    supplied by the handler (where the permission policy lives); an exception
    or a falsey result denies and prunes, never fails open.

    Returns the sorted list of artifact ids that were removed.
    """
    if not connection_id or not user_id:
        return []
    try:
        held = registry.get_connection_subscriptions(connection_id)
    except Exception as exc:  # defensive: an unreadable registry denies all
        logger.debug(f"Cannot read subscriptions for {connection_id}: {exc}")
        return []
    revoked = []
    for artifact_id in sorted(held):
        try:
            allowed = bool(is_authorized(artifact_id))
        except Exception as exc:
            logger.debug(
                f"Subscription re-authorization failed for artifact "
                f"{artifact_id} (connection {connection_id}): {exc}"
            )
            allowed = False
        if not allowed:
            registry.unsubscribe(user_id, artifact_id, connection_id)
            revoked.append(artifact_id)
    return revoked


async def relay_artifact_op(
    dispatcher: "GatewayDispatcher",
    artifact_id: int,
    op: Dict[str, object],
    actor_id: int,
    exclude_user_id: Optional[int] = None,
    exclude_connection_id: Optional[str] = None,
    seq: Optional[int] = None,
    forward_to_federation: bool = True,
) -> int:
    """
    Fan out an ARTIFACT_OP delta to the artifact's subscribers.

    Looks up the subscribers via the dispatcher's session manager backed
    artifact subscription registry and sends an ``ARTIFACT_OP`` payload to
    each. The op dict is NOT persisted here; the caller (a later group) is
    responsible for persistence.

    Args:
        dispatcher: Gateway dispatcher used to send frames.
        artifact_id: Artifact the op targets.
        op: The realtime op payload (must include ``op_type``).
        actor_id: User id that produced the op.
        exclude_user_id: Optionally skip every connection of one user. Use
            this only when the user must never see the op on ANY connection
            (e.g. the actor already applied it and has no cross-tab fabric).
        exclude_connection_id: Optionally skip exactly one connection
            (typically the actor's originating connection). A user may hold
            several connections (multi-tab); excluding by ``user_id`` alone
            would starve the actor's other tabs of the relay and let their
            optimistic state diverge until reload. Per-tab ``client_id``
            stamps let those tabs recognize and drop their own echo, so only
            the originating connection needs to be skipped here.

    Returns:
        Number of connections the op was delivered to.
    """
    registry = get_artifact_subscription_registry()
    # Subscriptions are only a routing hint. Revalidate the artifact and the
    # recipient's current capability/scope before every relay so access changes
    # take effect without waiting for a reconnect.
    import src.api as api
    import utils.config as config
    from src.core.artifacts.repository import get_artifact
    from src.core.artifacts.capabilities import capability_allows_artifact

    db = api.get_db()
    artifact = get_artifact(db, artifact_id) if db is not None else None
    if artifact is None:
        return 0
    # PERF-38: the capability verdict depends only on the artifact type and
    # the global config, never on the recipient. It used to be evaluated here
    # (without config) and again inside ``_has_artifact_access`` for every
    # distinct viewer. Resolve the config-explicit verdict once for the whole
    # event, use it as the fail-closed gate, and let each viewer's scope check
    # reuse it. Membership / ownership is still verified per viewer (L35).
    capability_verdict = capability_allows_artifact(
        artifact.artifact_type, config.get("artifacts", {}) or {}
    )
    if not capability_verdict:
        return 0

    subscribers = registry.get_subscribers(artifact_id)
    if exclude_user_id is not None:
        subscribers.discard(exclude_user_id)

    # Local fan-out is best-effort bookkeeping: an empty recipient set (the
    # actor's only connection is excluded, or every subscriber lives on a
    # sibling worker) must NOT short-circuit the federation hook below. The
    # early returns that used to sit here tied cross-instance delivery to
    # local presence, so a single-tab actor's ops never reached federated
    # peers at all.
    sent = 0
    connections = []
    if subscribers:
        session_manager: SessionManager = dispatcher._session_manager
        connections = session_manager.get_connections_for_users(list(subscribers))
        if exclude_connection_id is not None:
            # Multi-tab: keep the actor's user in the subscriber set so their
            # OTHER connections still receive the relay; only the originating
            # connection is filtered out here (it gets the ack echo instead).
            connections = [
                conn
                for conn in connections
                if conn.connection_id != exclude_connection_id
            ]

    if connections:
        d: Dict[str, object] = {
            # Snowflake ids exceed 2^53 — serialize as strings so JS clients
            # JSON.parse them losslessly (matches the REST SnowflakeID convention).
            "artifact_id": str(artifact_id),
            "actor_id": str(actor_id),
            "op": op,
        }
        # Carry the server-assigned op sequence so clients can order ops and
        # acknowledge their own pending edits (OT convergence).
        if seq is not None:
            d["seq"] = int(seq)
        payload = {
            "op": int(GatewayOpcode.ARTIFACT_OP),
            # ``connection.send_json`` bypasses the dispatcher backstop, so
            # stringify the nested ``op`` dict's ids here as well.
            "d": stringify_snowflake_ids(d),
        }

        from src.api.websocket.handlers.artifacts import ArtifactHandler

        access_checker = ArtifactHandler()
        # PERF-38: hand the single event-wide verdict to the checker so its
        # per-viewer scope checks do not re-evaluate it (see note above).
        access_checker._event_capability_verdict = capability_verdict
        # L35: the artifact row is already fetched once above; the remaining
        # cost was a fresh permission check PER CONNECTION even though access
        # is a property of the USER (one user with three tabs = three module
        # calls per op). Memoize per user_id so a relay does at most one
        # access check per distinct user, then filters their connections in
        # memory.
        access_cache: dict = {}
        eligible = []
        for conn in connections:
            uid = getattr(conn, "user_id", None)
            if uid in access_cache:
                allowed = access_cache[uid]
            else:
                try:
                    allowed = access_checker._has_artifact_access(
                        conn, artifact, "artifact.view"
                    )
                except Exception:  # a bad check must deny, not crash the relay
                    allowed = False
                access_cache[uid] = allowed
            if not allowed:
                continue
            if not (
                hasattr(conn, "is_selftest") and conn.is_selftest
            ) and not conn.check_rate_limit(dispatcher._rate_limit_per_minute):
                logger.debug(
                    f"Artifact op rate limited for user {getattr(conn, 'user_id', 'unknown')}, connection {conn.connection_id}"
                )
                continue
            eligible.append(conn)

        # PERF: each send is independently bounded by the 5s wait_for.
        # Issuing them serially made one slow/hung recipient stall the whole
        # fan-out for up to 5s *per connection* (O(N * 5s)). Start every
        # eligible send at once so the bound is a single timeout window
        # (O(5s)); a failed send is still isolated to itself and cannot stop
        # the other recipients.
        async def _send(conn) -> bool:
            try:
                result = await asyncio.wait_for(
                    dispatcher._send_to_connection(conn, payload),
                    timeout=5,
                )
                return result is True
            except Exception as send_error:
                # One unreachable member must not stop the fan-out.
                logger.debug(f"artifact broadcast to member failed: {send_error}")
                return False

        results = await asyncio.gather(*(_send(conn) for conn in eligible))
        sent = sum(results)

        logger.debug(
            f"Relayed ARTIFACT_OP for artifact {artifact_id} from {actor_id} "
            f"to {sent}/{len(connections)} connections"
        )

    # Federation hook: after the local fan-out, forward the op to any
    # federation links whose remote server owns this artifact. This must never
    # break local relay, so failures are isolated to the federation layer.
    # Inbound (already-federated) relays pass ``forward_to_federation=False``
    # to avoid ping-ponging the same op between two instances forever.
    if forward_to_federation:
        try:
            from src.core.artifacts.federation import get_artifact_federation_bridge

            bridge = get_artifact_federation_bridge()
            if bridge is not None:
                # The artifact was already fetched above for the access
                # checks; hand its server id over so the bridge does not
                # issue a second full artifact read (and JSON parse) for the
                # same op.
                bridge.forward_artifact_op(
                    artifact_id=artifact_id,
                    op=op,
                    actor_id=actor_id,
                    server_id=getattr(artifact, "server_id", None),
                )
        except Exception as e:  # pragma: no cover - federation is best-effort
            logger.debug(
                f"Federation forward of ARTIFACT_OP for artifact {artifact_id} "
                f"failed (non-fatal): {e}"
            )

    return sent


async def send_artifact_sync(
    connection: Connection,
    artifact_id: int,
    snapshot: Dict[str, object],
    ops: Optional[list] = None,
    rate_limit_per_minute: Optional[int] = None,
    snapshot_truncated: bool = False,
    rev: Optional[int] = None,
) -> bool:
    """
    Send an ARTIFACT_SYNC full snapshot to a single connection.

    Used to bootstrap a late joiner. The snapshot dict is provided by the
    caller (typically fetched from the artifact repository); this function
    only builds and emits the gateway payload through the connection's own
    send path, respecting its rate limit.

    Args:
        connection: Target connection.
        artifact_id: Artifact the snapshot belongs to.
        snapshot: Full snapshot payload (caller-provided).
        ops: Optional persisted ops to replay to the joiner (each entry is
            ``{seq, op_type, actor_id, created_at, op}``). The aggregate size
            is capped (see :func:`cap_sync_ops`); only the fitting prefix is
            shipped and the client resumes from its advanced ``base_seq``.
        rate_limit_per_minute: The gateway's configured per-connection
            limit. When omitted the connection's own default is used, so a
            tighter operator-configured gateway limit is honored here too
            (matching ``send_sum_sync``).
        snapshot_truncated: True when the caller omitted an oversized
            payload (see :func:`cap_snapshot_payload`); the frame then
            carries the flag so the client fetches the body over REST.
        rev: The artifact's current revision (dedicated column). Carried on
            the frame so a late joiner restores its editor rev chain even
            though the revision no longer lives inside the payload.

    Returns:
        True if the frame was sent successfully.
    """
    limit = (
        int(rate_limit_per_minute)
        if rate_limit_per_minute is not None
        else getattr(connection, "rate_limit_per_minute", 120)
    )
    if not (
        hasattr(connection, "is_selftest") and connection.is_selftest
    ) and not connection.check_rate_limit(limit):
        logger.debug(
            f"Artifact sync rate limited for connection {connection.connection_id}"
        )
        return False

    try:
        # SECURITY: build the frame (incl. the recursive
        # ``stringify_snowflake_ids`` walk) inside the fail-closed try. A
        # snapshot handed to this sender without going through
        # ``cap_snapshot_payload`` can still be pathologically deep
        # (``RecursionError`` in the Python walker, which the C encoder
        # tolerates) or carry a >4300-digit int in an id field
        # (``ValueError`` from ``str()``); both used to escape past the
        # documented ``False``-on-failure contract instead of failing
        # closed here.
        #
        # SECURITY: bound the AGGREGATE ops size before the same walk expands
        # them. Each op is capped on persist and the list in count, but their
        # sum is not, so a late joiner could receive ~128 MB in one frame.
        ops = cap_sync_ops(ops)
        payload = {
            "op": int(GatewayOpcode.ARTIFACT_SYNC),
            # The caller-provided ``snapshot`` body and replay ``ops`` carry ids
            # (whiteboard element ids, op ``actor_id``/``block_id``); this path
            # bypasses the dispatcher backstop, so stringify them here.
            "d": stringify_snowflake_ids(
                {
                    # String ids: see note in relay_artifact_op about 2^53.
                    "artifact_id": str(artifact_id),
                    "snapshot": snapshot,
                    "ops": ops,
                    # L36: True when the payload was omitted because it exceeded
                    # the snapshot cap; the client must fetch the body over REST.
                    "snapshot_truncated": bool(snapshot_truncated),
                    "rev": rev if rev is not None else 0,
                }
            ),
        }
        return await connection.send_json(payload)
    except Exception as e:  # pragma: no cover - defensive
        logger.debug(f"Failed to send ARTIFACT_SYNC to {connection.connection_id}: {e}")
        return False


async def send_artifact_ack(
    connection: Connection,
    artifact_id: int,
    op: Dict[str, object],
    seq: int,
    rate_limit_per_minute: Optional[int] = None,
) -> bool:
    """Echo a persisted op back to its actor with the assigned ``seq``.

    The actor already applied the op optimistically, so this frame is not a
    re-application; the client recognises its own ``client_id`` and treats the
    echo as an acknowledgement that lets it commit the pending op.

    ``rate_limit_per_minute`` is the gateway's configured per-connection
    limit; when omitted the connection's own default is used (matching
    ``send_sum_sync``).
    """
    limit = (
        int(rate_limit_per_minute)
        if rate_limit_per_minute is not None
        else getattr(connection, "rate_limit_per_minute", 120)
    )
    if not (
        hasattr(connection, "is_selftest") and connection.is_selftest
    ) and not connection.check_rate_limit(limit):
        return False

    actor_id = getattr(connection, "user_id", None)
    payload = {
        "op": int(GatewayOpcode.ARTIFACT_OP),
        "d": stringify_snowflake_ids(
            {
                # String ids: see note in relay_artifact_op about 2^53.
                "artifact_id": str(artifact_id),
                "actor_id": str(actor_id) if actor_id is not None else None,
                "seq": int(seq),
                "op": op,
            }
        ),
    }
    try:
        return await connection.send_json(payload)
    except Exception as e:  # pragma: no cover - defensive
        logger.debug(f"Failed to ack ARTIFACT_OP to {connection.connection_id}: {e}")
        return False


async def send_artifact_op_rejected(
    connection: Connection,
    artifact_id: int,
    op: Dict[str, object],
    current_rev: int,
    reason: str = "stale revision",
    rate_limit_per_minute: Optional[int] = None,
) -> bool:
    """Tell an actor its ARTIFACT_OP was rejected and why.

    Used by the gateway op rev guard: an ``edit`` op whose ``rev`` is older
    than the artifact's committed revision is not persisted or relayed — the
    sender must re-fetch and re-base. The frame echoes the offending op so
    the client can match it against its own ``client_id``.
    """
    limit = (
        int(rate_limit_per_minute)
        if rate_limit_per_minute is not None
        else getattr(connection, "rate_limit_per_minute", 120)
    )
    if not (
        hasattr(connection, "is_selftest") and connection.is_selftest
    ) and not connection.check_rate_limit(limit):
        return False

    payload = {
        "op": int(GatewayOpcode.ARTIFACT_OP_REJECTED),
        "d": stringify_snowflake_ids(
            {
                "artifact_id": str(artifact_id),
                "reason": reason,
                "current_rev": int(current_rev),
                "op": op,
            }
        ),
    }
    try:
        return await connection.send_json(payload)
    except Exception as e:  # pragma: no cover - defensive
        logger.debug(
            f"Failed to send ARTIFACT_OP_REJECTED to {connection.connection_id}: {e}"
        )
        return False
