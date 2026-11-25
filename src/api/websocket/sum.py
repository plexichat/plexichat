"""
PlexiSum real-time fabric - Subscriber registry and relay helpers.

This module is the real-time foundation for collaborative workbooks. It
mirrors the artifact fabric (``src.api.websocket.artifacts``):

- keeps an in-memory registry of which users/connections are subscribed to
  which workbook (multi-tab safe, connection tracked), and
- provides async helpers to relay a ``SUM_OP`` delta to the workbook's other
  subscribers and to send a ``SUM_SYNC`` snapshot (current revision + op
  replay) to a single connection for late-joiner bootstrap and conflict
  recovery.

The REST API remains the authoritative persistence path; this fabric only
relays deltas and snapshots. Authorization is revalidated against the Sum
domain before every relay so grant/scope changes take effect immediately.
"""

import asyncio
import threading
from typing import Any, Dict, List, Optional, Set, TYPE_CHECKING

import utils.logger as logger
from src.core.events.snowflakes import stringify_snowflake_ids

from src.api.websocket.boundaries import subscription_allowed
from src.api.websocket.subscription_index import SubscriptionIndex
from src.api.websocket.opcodes import GatewayOpcode
from src.api.websocket.connection import Connection

if TYPE_CHECKING:
    from src.api.websocket.dispatcher import GatewayDispatcher


class SumSubscriptionRegistry:
    """In-memory registry mapping workbook_id -> set of subscribed user_ids."""

    def __init__(self) -> None:
        self._subs: Dict[int, Set[int]] = {}
        # Track subscriptions by connection as well as user. A user may have
        # multiple tabs, and disconnecting one tab must not revive or remove
        # subscriptions belonging to another tab.
        self._connection_subs: Dict[str, Set[int]] = {}
        self._connection_users: Dict[str, int] = {}
        # (user_id, workbook_id) -> number of that user's connections holding
        # the subscription. O(1) "last tab" check; replaces a full scan of
        # _connection_subs on every unsubscribe.
        self._index = SubscriptionIndex()
        self._lock = threading.Lock()

    def connection_count(self, user_id: int, workbook_id: int) -> int:
        """Number of ``user_id``'s connections subscribed to ``workbook_id``."""
        with self._lock:
            return self._index.count(user_id, workbook_id)

    def subscribe(
        self, user_id: int, workbook_id: int, connection_id: Optional[str] = None
    ) -> bool:
        """Subscribe a user/connection to a workbook.

        Returns False (and does nothing) when the connection is already at its
        subscription cap and this is a new workbook.
        """
        with self._lock:
            wid = int(workbook_id)
            uid = int(user_id)
            held = (
                self._connection_subs.get(connection_id, set())
                if connection_id
                else set()
            )
            if connection_id and not subscription_allowed(len(held), wid, held):
                return False
            self._subs.setdefault(wid, set()).add(uid)
            if connection_id:
                previous_user = self._connection_users.get(connection_id)
                already_held = wid in held
                if previous_user is not None and previous_user != uid and already_held:
                    self._index.discard(previous_user, wid)
                    self._index.add(uid, wid)
                elif not already_held:
                    self._index.add(uid, wid)
                self._connection_subs.setdefault(connection_id, set()).add(wid)
                self._connection_users[connection_id] = uid
                self._index.add_connection(uid, connection_id)
        return True

    def unsubscribe(
        self, user_id: int, workbook_id: int, connection_id: Optional[str] = None
    ) -> None:
        """Unsubscribe a user/connection from a workbook.

        Multi-tab safe: when ``connection_id`` is given, only that connection's
        subscription is removed. The user is dropped from the global
        ``_subs`` set only when no remaining connection by the same user is
        still subscribed to the workbook, so one tab unsubscribing (or being
        torn down) cannot silence SUM_OP relays to the user's other tabs.
        """
        with self._lock:
            wid = int(workbook_id)
            uid = int(user_id)
            if connection_id:
                workbooks = self._connection_subs.get(connection_id)
                if workbooks is not None and wid in workbooks:
                    workbooks.discard(wid)
                    self._index.discard(uid, wid)
                    if not workbooks:
                        self._connection_subs.pop(connection_id, None)
                        self._connection_users.pop(connection_id, None)
                        self._index.discard_connection(uid, connection_id)
            # Indexed O(1) lookup replaces the former O(all connections) scan.
            still_subscribed = bool(connection_id) and self._index.count(uid, wid) > 0
            if not still_subscribed:
                subs = self._subs.get(wid)
                if subs is not None:
                    subs.discard(uid)
                    if not subs:
                        self._subs.pop(wid, None)

    def get_subscribers(self, workbook_id: int) -> Set[int]:
        """Return the set of subscribed user_ids for a workbook (copy)."""
        with self._lock:
            return set(self._subs.get(int(workbook_id), set()))

    def get_connection_subscriptions(self, connection_id: str) -> Set[int]:
        """Workbook ids currently held by one connection (copy)."""
        if not connection_id:
            return set()
        with self._lock:
            return set(self._connection_subs.get(connection_id, set()))

    def unsubscribe_all(self, user_id: int) -> None:
        """Remove a user from every workbook subscription."""
        with self._lock:
            # Only this user's connections are visited (indexed), not every
            # connection held by the process.
            connection_ids = self._index.drop_user(user_id)
            for workbook_id in list(self._subs):
                subs = self._subs[workbook_id]
                subs.discard(int(user_id))
                if not subs:
                    self._subs.pop(workbook_id, None)
            for connection_id in connection_ids:
                self._connection_subs.pop(connection_id, None)
                self._connection_users.pop(connection_id, None)

    def unsubscribe_connection(
        self, connection_id: str, user_id: Optional[int] = None
    ) -> None:
        """Remove exactly one connection's subscriptions on WebSocket close."""
        with self._lock:
            workbook_ids = self._connection_subs.pop(connection_id, set())
            tracked_user_id = self._connection_users.pop(connection_id, None)
            effective_user_id = int(user_id) if user_id is not None else tracked_user_id
            if effective_user_id is not None:
                self._index.discard_connection(int(effective_user_id), connection_id)
            for workbook_id in workbook_ids:
                if effective_user_id is not None:
                    euid = int(effective_user_id)
                    self._index.discard(euid, workbook_id)
                    still_subscribed = self._index.count(euid, workbook_id) > 0
                else:
                    euid = None
                    still_subscribed = False
                subs = self._subs.get(workbook_id)
                if subs is None:
                    continue
                if euid is not None and not still_subscribed:
                    subs.discard(euid)
                if not subs:
                    self._subs.pop(workbook_id, None)


_sum_subscription_registry = SumSubscriptionRegistry()


def get_sum_subscription_registry() -> SumSubscriptionRegistry:
    """Return the process-wide Sum subscription registry."""
    return _sum_subscription_registry


def prune_unauthorized_subscriptions(
    registry: SumSubscriptionRegistry,
    connection_id: str,
    user_id: int,
    is_authorized,
) -> list:
    """Drop this connection's workbook subscriptions that now fail authz.

    Mirrors the artifact fabric helper: a workbook grant can be revoked while
    the socket stays open, so every Sum opcode re-checks the caller's current
    authorization and prunes stale subscriptions. Errors and falsey verdicts
    deny. Returns the sorted list of removed workbook ids.
    """
    if not connection_id or not user_id:
        return []
    try:
        held = registry.get_connection_subscriptions(connection_id)
    except Exception as exc:
        logger.debug(f"Cannot read Sum subscriptions for {connection_id}: {exc}")
        return []
    revoked = []
    for workbook_id in sorted(held):
        try:
            allowed = bool(is_authorized(workbook_id))
        except Exception as exc:
            logger.debug(
                f"Sum subscription re-authorization failed for workbook "
                f"{workbook_id} (connection {connection_id}): {exc}"
            )
            allowed = False
        if not allowed:
            registry.unsubscribe(user_id, workbook_id, connection_id)
            revoked.append(workbook_id)
    return revoked


def _get_sum_manager():
    """Resolve the process-local Sum manager, with a fixture-safe fallback."""
    from src.core.suite import sum as sum_domain

    try:
        return sum_domain.get_manager()
    except RuntimeError:
        import src.api as api
        from src.core.suite.sum.manager import SumManager

        db = api.get_db()
        if db is None:
            raise RuntimeError("PlexiSum database unavailable")
        return SumManager(db, servers_module=api.get_servers())


def _capability_allows_sum() -> bool:
    """Fail closed unless the plexisum capability is fully available."""
    try:
        from src.core.artifacts.capabilities import get_capability, is_usable

        return is_usable(get_capability("plexisum").state)
    except Exception:  # pragma: no cover - defensive
        return False


async def relay_sum_op(
    dispatcher: "GatewayDispatcher",
    workbook_id: int,
    op: Dict[str, object],
    actor_id: int,
    exclude_user_id: Optional[int] = None,
    exclude_connection_id: Optional[str] = None,
) -> int:
    """
    Fan out a SUM_OP delta to the workbook's other subscribers.

    Subscriptions are only a routing hint: every recipient is revalidated
    against the Sum domain (``SumManager.get_workbook``) before the frame is
    sent, so grant revocations and scope changes take effect without waiting
    for a reconnect. Delivery reuses the dispatcher send path and the
    per-connection rate limit.

    ``exclude_connection_id`` skips exactly one connection (the originating
    tab). A user may hold several connections; excluding by ``user_id`` alone
    would starve the actor's other tabs of the relay and leave their grid
    stale until a reload. Ops are idempotent by ``operation_id``, so those
    tabs applying the delta as a remote edit cannot double-apply.

    Returns the number of connections the op was delivered to.
    """
    if not _capability_allows_sum():
        return 0
    try:
        manager = _get_sum_manager()
    except RuntimeError:
        return 0

    subscribers = get_sum_subscription_registry().get_subscribers(workbook_id)
    if exclude_user_id is not None:
        subscribers.discard(int(exclude_user_id))
    if not subscribers:
        return 0

    session_manager = dispatcher._session_manager
    connections = session_manager.get_connections_for_users(list(subscribers))
    if exclude_connection_id is not None:
        connections = [
            conn for conn in connections if conn.connection_id != exclude_connection_id
        ]
    if not connections:
        return 0

    # This helper sends through ``connection.send_json`` directly, bypassing
    # the dispatcher's ``stringify_snowflake_ids`` backstop, so the *nested*
    # op dict must be stringified here too: its ``sheet_id``/``actor_id``/
    # ``client_id`` fields would otherwise cross the wire as JSON numbers and
    # be rounded by the client past 2^53.
    payload = {
        "op": int(GatewayOpcode.SUM_OP),
        "d": stringify_snowflake_ids(
            {
                # Snowflake ids exceed 2^53 — serialize as strings so JS
                # clients JSON.parse them losslessly (matches REST).
                "workbook_id": str(workbook_id),
                "actor_id": str(actor_id),
                "op": op,
            }
        ),
    }

    # Cache authorization results for this relay burst
    _auth_cache: Dict[int, bool] = {}
    eligible = []
    for conn in connections:
        if not conn.user_id:
            continue
        uid = int(conn.user_id)
        if uid not in _auth_cache:
            try:
                manager.get_workbook(uid, int(workbook_id))
                _auth_cache[uid] = True
            except Exception:
                _auth_cache[uid] = False
        if not _auth_cache[uid]:
            continue
        if not (
            hasattr(conn, "is_selftest") and conn.is_selftest
        ) and not conn.check_rate_limit(dispatcher._rate_limit_per_minute):
            continue
        eligible.append(conn)

    # PERF: start all eligible sends concurrently instead of awaiting each
    # 5s-bound send in turn (O(N * 5s) for a slow recipient). Each send keeps
    # its own timeout and exception isolation; a single failure does not stop
    # the rest of the fan-out.
    async def _send(conn) -> bool:
        try:
            result = await asyncio.wait_for(
                dispatcher._send_to_connection(conn, payload),
                timeout=5,
            )
            return result is True
        except Exception as send_error:
            logger.debug(f"sum broadcast to member failed: {send_error}")
            return False

    results = await asyncio.gather(*(_send(conn) for conn in eligible))
    sent = sum(results)

    logger.debug(
        f"Relayed SUM_OP for workbook {workbook_id} from {actor_id} "
        f"to {sent}/{len(connections)} connections"
    )
    return sent


async def send_sum_sync(
    connection: Connection,
    workbook_id: int,
    revision: int,
    ops: Optional[List[Dict[str, Any]]] = None,
    rate_limit_per_minute: Optional[int] = None,
) -> bool:
    """
    Send a SUM_SYNC snapshot to a single connection.

    Used to bootstrap late joiners (subscribe) and to recover senders after a
    revision conflict. ``ops`` is the ordered list of persisted operations
    (in ``result_revision`` order) for replay after the client's last known
    revision. ``rate_limit_per_minute`` is the gateway's configured per-connection
    limit; when omitted the connection's own default is used.
    """
    limit = (
        int(rate_limit_per_minute)
        if rate_limit_per_minute is not None
        else getattr(connection, "rate_limit_per_minute", 120)
    )
    if not (
        hasattr(connection, "is_selftest") and connection.is_selftest
    ) and not connection.check_rate_limit(limit):
        logger.debug(f"Sum sync rate limited for connection {connection.connection_id}")
        return False

    # ``ops`` entries carry ``actor_id`` and a nested ``op`` dict with
    # ``sheet_id``; stringify the whole frame (idempotent on the top-level
    # strings) since this bypasses the dispatcher backstop.
    payload = {
        "op": int(GatewayOpcode.SUM_SYNC),
        "d": stringify_snowflake_ids(
            {
                # String id: see note in relay_sum_op about 2^53 precision.
                "workbook_id": str(workbook_id),
                "revision": int(revision),
                "ops": ops or [],
            }
        ),
    }
    try:
        return await connection.send_json(payload)
    except Exception as e:  # pragma: no cover - defensive
        logger.debug(f"Failed to send SUM_SYNC to {connection.connection_id}: {e}")
        return False
