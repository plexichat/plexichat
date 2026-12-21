"""
WebSocket Gateway Module - WebSocket gateway for Plexichat.

Provides real-time event delivery to connected clients.

Usage:
    from src.api.websocket import setup, get_router

    # Setup gateway
    setup(auth_module=auth, events_module=events)

    # Add to FastAPI app
    app.include_router(get_router())
"""

import asyncio
import math
import random
import threading
from typing import Any, Optional, cast

import utils.config as config
import utils.logger as logger

from .opcodes import GatewayOpcode, GatewayCloseCode
from .connection import Connection, ConnectionState
from .session import SessionManager
from .dispatcher import GatewayDispatcher
from src.core.events.dedupe import CrossWorkerDedupe, cross_worker_dedupe
from src.utils.system_alerts import record_system_alert as _record_system_alert
from .boundaries import decode_cross_worker_event
from src.core.security.hardening import HardeningViolation

__all__ = [
    "setup",
    "get_router",
    "get_session_manager",
    "get_dispatcher",
    "is_setup",
    "broadcast_server_status",
    "broadcast_ratchet_update",
    "close_all_connections",
    "start_cross_worker_listener",
    "stop_cross_worker_listener",
    "cross_worker_listener_status",
    "set_cross_worker_dedupe",
    "get_poll_tuning",
    "update_poll_tuning",
    "GatewayOpcode",
    "GatewayCloseCode",
    "Connection",
    "ConnectionState",
    "SessionManager",
    "GatewayDispatcher",
]


# --- Inbound flood guard registration -------------------------------------
# ``INBOUND_RATE_LIMITS`` in ``.handlers`` is the only per-connection inbound
# frame-rate ceiling. VOICE_SPEAKING was left out on the assumption that the
# signaling idle sweeper bounds it; it does not, because every speaking frame
# calls ``signaling.record_activity`` which REFRESHES the idle clock. Each
# frame then pays an O(channel-members) threadpool DB visibility walk plus two
# recipient fan-outs, so one authenticated socket can loop it without bound.
# Register a generous sliding window at package init so every OpcodeHandler
# enforces it; setdefault keeps the dispatch table authoritative and lets a
# tighter configured value win.
def _register_inbound_flood_limits() -> None:
    from .handlers import INBOUND_RATE_LIMITS

    INBOUND_RATE_LIMITS.setdefault(int(GatewayOpcode.VOICE_SPEAKING), (200, 10.0))


_register_inbound_flood_limits()


# Valkey pub/sub channel name — must match the constant in
# ``src.core.events.manager``.
_CROSS_WORKER_CHANNEL = "events:cross_worker"

_session_manager: Optional[SessionManager] = None
_dispatcher: Optional[GatewayDispatcher] = None
_auth_module = None
_events_module = None
_presence_module = None
_servers_module = None
_setup_complete = False

# Cross-worker listener state
_cross_worker_task: Optional[asyncio.Task] = None
_cross_worker_stop: threading.Event = threading.Event()

# Dedupe registry used by THIS listener's worker.  A listener bound
# to one worker must consult that worker's own registry (shared with
# its publisher) and never a sibling's: one process-wide registry
# conflated the two and lost peer delivery.  Defaults to the process
# singleton for the single-worker-per-process production layout.
_cross_worker_dedupe: CrossWorkerDedupe = cross_worker_dedupe


def set_cross_worker_dedupe(dedupe: CrossWorkerDedupe) -> None:
    """Bind the dedupe registry for this listener's worker instance."""
    global _cross_worker_dedupe
    _cross_worker_dedupe = dedupe


# Tunable constants for the cross-worker poll loop (exposed at module
# level so chaos tests can shrink them without patching function locals).
_POLL_INTERVAL_SEC: float = 0.1
_HEARTBEAT_INTERVAL_POLLS: int = 300
_MAX_BACKOFF_SEC: float = 60.0
_BACKOFF_RESET_AFTER_POLLS: int = 600  # ~60 s at 100 ms poll interval
_INITIAL_BACKOFF_SEC: float = 1.0
_GLIDE_REQUEST_TIMEOUT_MS: int = 5000
_HEARTBEAT_ALERT_INTERVAL_SEC: float = 300.0  # record a heartbeat alert every 5 min

# Observable listener health — updated by the poll loop, read by /health.
_listener_status: str = "disabled"
_listener_backoff_sec: float = 1.0
_listener_poll_count: int = 0
_listener_lock: threading.Lock = threading.Lock()


def _update_listener_status(
    status: str,
    backoff_sec: Optional[float] = None,
    poll_count: Optional[int] = None,
) -> None:
    """Atomically update the listener-health globals."""
    global _listener_status, _listener_backoff_sec, _listener_poll_count
    with _listener_lock:
        _listener_status = status
        if backoff_sec is not None:
            _listener_backoff_sec = backoff_sec
        if poll_count is not None:
            _listener_poll_count = poll_count


def cross_worker_listener_status() -> dict:
    """Return observable health metrics for the cross-worker listener.

    Safe to call from any thread.  Returns a dict with keys
    ``enabled``, ``status``, ``backoff_sec``, ``poll_count``, and
    ``running`` (bool).

    When Valkey is disabled ``enabled`` is ``false`` and other
    fields are omitted.
    """
    import utils.config as _cfg

    valkey_cfg = _cfg.get("valkey") or _cfg.get("redis") or {}
    if not valkey_cfg.get("enabled", False):
        return {"enabled": False}

    with _listener_lock:
        return {
            "enabled": True,
            "status": _listener_status,
            "backoff_sec": _listener_backoff_sec,
            "poll_count": _listener_poll_count,
            "running": _cross_worker_task is not None and not _cross_worker_task.done(),
            "worker_id": _get_worker_id(),
            "dedupe": _cross_worker_dedupe.metrics(),
            "tuning": {
                "poll_interval_sec": _POLL_INTERVAL_SEC,
                "heartbeat_interval_polls": _HEARTBEAT_INTERVAL_POLLS,
                "max_backoff_sec": _MAX_BACKOFF_SEC,
                "backoff_reset_after_polls": _BACKOFF_RESET_AFTER_POLLS,
                "initial_backoff_sec": _INITIAL_BACKOFF_SEC,
                "glide_request_timeout_ms": _GLIDE_REQUEST_TIMEOUT_MS,
                "heartbeat_alert_interval_sec": _HEARTBEAT_ALERT_INTERVAL_SEC,
            },
        }


#: Fallbacks for the tunables :func:`setup` hands to ``SessionManager`` and
#: ``GatewayDispatcher``. Keep in step with ``config_defaults.websocket``.
_SETUP_TUNING_DEFAULTS = {
    "heartbeat_interval_ms": 45000,
    "session_timeout_ms": 60000,
    "max_connections_per_user": 5,
    "rate_limit_per_minute": 120,
}


def _websocket_tuning() -> dict:
    """Return the ``websocket`` config section, tolerating a bad one.

    ``config.get`` raises when the config loader was never initialised (a bare
    embedded import) and the section may be any YAML scalar. Neither may break
    gateway startup: fall back to an empty section so the built-in defaults
    apply.
    """
    try:
        section = config.get("websocket", {})
    except Exception:
        return {}
    return section if isinstance(section, dict) else {}


def _tuning_value(section: dict, key: str) -> int:
    """Resolve one positive-integer tuning value from config.

    A missing, non-numeric or non-positive value falls back to the default:
    a zero/negative heartbeat or connection cap is a misconfiguration, not a
    request to disable the gateway.
    """
    default = _SETUP_TUNING_DEFAULTS[key]
    try:
        value = int(section.get(key, default))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def setup(
    auth_module=None,
    events_module=None,
    presence_module=None,
    servers_module=None,
    heartbeat_interval_ms: Optional[int] = None,
    session_timeout_ms: Optional[int] = None,
    max_connections_per_user: Optional[int] = None,
    rate_limit_per_minute: Optional[int] = None,
) -> None:
    """
    Initialize the WebSocket gateway module.

    Args:
        auth_module: Auth module for token verification
        events_module: Events module for event subscription
        presence_module: Presence module for status updates
        servers_module: Servers module for guild data
        heartbeat_interval_ms: Heartbeat interval in milliseconds. When
            omitted, ``websocket.heartbeat_interval_ms`` from config is used.
        session_timeout_ms: Session timeout for resume. When omitted,
            ``websocket.session_timeout_ms`` from config is used.
        max_connections_per_user: Max concurrent connections per user. When
            omitted, ``websocket.max_connections_per_user`` from config is used.
        rate_limit_per_minute: Max events per minute per connection. When
            omitted, ``websocket.rate_limit_per_minute`` from config is used.
    """
    global _session_manager, _dispatcher, _auth_module, _events_module
    global _presence_module, _servers_module, _setup_complete

    # The tuning knobs are declared in the ``websocket`` config section, but
    # setup() used to keep its hard-coded parameter defaults no matter what the
    # operator configured: every caller omitted them, so a config override was
    # silently shadowed. Resolve omitted arguments from config; an explicit
    # argument still wins (tests and embedded callers rely on that).
    tuning = _websocket_tuning()
    if heartbeat_interval_ms is None:
        heartbeat_interval_ms = _tuning_value(tuning, "heartbeat_interval_ms")
    if session_timeout_ms is None:
        session_timeout_ms = _tuning_value(tuning, "session_timeout_ms")
    if max_connections_per_user is None:
        max_connections_per_user = _tuning_value(tuning, "max_connections_per_user")
    if rate_limit_per_minute is None:
        rate_limit_per_minute = _tuning_value(tuning, "rate_limit_per_minute")

    _auth_module = auth_module
    _events_module = events_module
    _presence_module = presence_module
    _servers_module = servers_module

    _session_manager = SessionManager(
        heartbeat_interval_ms=heartbeat_interval_ms,
        session_timeout_ms=session_timeout_ms,
        max_connections_per_user=max_connections_per_user,
    )

    _dispatcher = GatewayDispatcher(
        session_manager=_session_manager,
        events_module=_events_module,
        rate_limit_per_minute=rate_limit_per_minute,
    )

    if _events_module:
        _events_module.subscribe(_dispatcher.on_event, critical=True)

    _setup_complete = True


def _ensure_setup() -> None:
    """Ensure module is set up before use."""
    if not _setup_complete:
        raise RuntimeError(
            "WebSocket gateway not initialized. Call websocket.setup() first."
        )


def get_router():
    """Get the FastAPI router for the gateway endpoint."""
    _ensure_setup()
    from .gateway import router

    return router


def get_session_manager() -> SessionManager:
    """Get the session manager instance."""
    _ensure_setup()
    assert _session_manager is not None
    return _session_manager


def get_dispatcher() -> GatewayDispatcher:
    """Get the gateway dispatcher instance."""
    _ensure_setup()
    assert _dispatcher is not None
    return _dispatcher


def get_auth_module():
    """Get the auth module."""
    _ensure_setup()
    return _auth_module


def get_presence_module():
    """Get the presence module."""
    _ensure_setup()
    return _presence_module


def get_servers_module():
    """Get the servers module."""
    _ensure_setup()
    return _servers_module


def is_setup() -> bool:
    """Check if the gateway module is initialized."""
    return _setup_complete


async def broadcast_server_status(status_data: dict) -> int:
    """Broadcast server status to all connected clients."""
    if not _setup_complete or _dispatcher is None:
        return 0
    return await _dispatcher.broadcast_server_status(status_data)


async def broadcast_ratchet_update(
    conversation_id: int,
    update_data: dict,
) -> int:
    """Broadcast a RATCHET_UPDATE to all connected clients."""
    if not _setup_complete or _dispatcher is None:
        return 0
    return await _dispatcher.broadcast_ratchet_update(
        conversation_id=conversation_id,
        update_data=update_data,
    )


async def close_all_connections(
    close_code: int = 4017,
    reason: str = "Server shutting down",
    notify_first: bool = True,
    grace_period_seconds: float = 2.0,
) -> int:
    """Gracefully close all WebSocket connections."""
    if not _setup_complete or _dispatcher is None:
        return 0
    return await _dispatcher.close_all_connections(
        close_code=close_code,
        reason=reason,
        notify_first=notify_first,
        grace_period_seconds=grace_period_seconds,
    )


# ---------------------------------------------------------------------------
# Cross-worker event listener (Valkey pub/sub → local WebSocket dispatch)
# ---------------------------------------------------------------------------


def _get_worker_id() -> str:
    """Return this worker's identity from the session manager."""
    if _session_manager is not None:
        return _session_manager.worker_id
    return "unknown"


# Attributes a pub/sub message object may expose its payload under.
# ``glide_sync.PubSubMsg`` (the object the listener's dedicated client
# returns) uses ``message``; older wrappers and test doubles used
# ``payload``. ``str(msg)`` is only a last resort for a bare value: for a
# PubSubMsg it is the dataclass repr, not the payload, and feeding that repr
# to the bounded envelope decoder silently dropped EVERY cross-worker event.
_PUBSUB_PAYLOAD_ATTRS = ("message", "payload")


def _pubsub_message_text(msg: Any) -> Optional[str]:
    """Return the UTF-8 payload text of one pub/sub message, or ``None``.

    Fail closed on an undecodable payload: the caller skips the message
    rather than handing the envelope decoder a non-JSON repr.
    """
    for attr in _PUBSUB_PAYLOAD_ATTRS:
        raw = getattr(msg, attr, None)
        if isinstance(raw, (bytes, bytearray, memoryview)):
            try:
                return bytes(raw).decode("utf-8")
            except UnicodeDecodeError:
                return None
        if isinstance(raw, str):
            return raw
    if isinstance(msg, (bytes, bytearray, memoryview)):
        try:
            return bytes(msg).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(msg, str):
        return msg
    if msg is None:
        return None
    # Preserve the historical behaviour for custom message objects that only
    # define ``__str__``; the decoder still rejects a non-JSON result.
    return str(msg)


# Resource ids that identify one piece of state on the bus. The ordering key
# deliberately omits the event type: a delayed ARTIFACT_DELETE must be compared
# with a newer ARTIFACT_CREATE for the SAME artifact, not filed under a
# different key where it would escape the guard and resurrect the deletion.
#
# Most-specific first: an event's own ``id`` (the message/thread/channel it is
# about) outranks the broad scope ids (conversation/channel/server/user).
# Message-family payloads carry the message id as ``id`` and the containing
# channel as ``channel_id``; keying them by channel made every message in a
# channel share ONE watermark, so a delayed MESSAGE_CREATE for message B was
# dropped as "stale" after a newer event for message A -- silently losing B on
# that worker while the publishing worker's clients saw it. Scope ids remain
# as fallbacks for payloads with no object id (typing, presence, receipts).
_CROSS_WORKER_ORDER_ID_FIELDS = (
    "artifact_id",
    "workbook_id",
    "message_id",
    "id",
    "conversation_id",
    "channel_id",
    "server_id",
    "user_id",
)

# Session revocations must ALWAYS reach the receiving worker: a stale
# revocation is harmless (it closes only the sockets named by its session ids)
# while dropping one would leave a revoked principal's socket open. Ordering
# never gates fail-closed authorization events.
_CROSS_WORKER_ORDER_EXEMPT_TYPES = frozenset({"SECURITY_LOGOUT", "SECURITY_ALERT"})


def _cross_worker_order_key(event_type: str, event_data: object) -> Optional[str]:
    """Bounded per-resource key for the monotonic cross-worker guard."""
    if event_type in _CROSS_WORKER_ORDER_EXEMPT_TYPES or not isinstance(
        event_data, dict
    ):
        return None
    for field in _CROSS_WORKER_ORDER_ID_FIELDS:
        value = event_data.get(field)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value)[:128]
            if text:
                return f"{field}:{text}"
    return None


async def _handle_cross_worker_message(raw_message: str) -> None:
    """Parse a cross-worker event and dispatch it to local connections."""
    # Peer-published envelopes are untrusted: the publisher-side
    # _CROSS_WORKER_DATA_BYTE_CEILING only bounds events emitted through
    # EventManager._publish_cross_worker. A peer publishing directly to the
    # shared channel could otherwise force unbounded allocation in json.loads
    # (and recursion in downstream helpers) with an oversized or pathological
    # envelope. Decode under the gateway's bounded parser and drop fail-closed
    # on any violation, so a malformed envelope never reaches the intent gate.
    try:
        payload = decode_cross_worker_event(raw_message)
    except (HardeningViolation, ValueError):
        logger.debug("Cross-worker: rejected oversized/malformed envelope")
        return

    source_worker = payload.get("sw", "")
    # Echo protection (B5): only skip our own published events. Events tagged
    # with an empty or "unknown" worker id (published before set_worker_id /
    # before session-manager identity assignment) can never be assumed to be
    # our own echo — dropping them on multi-worker deployments silently
    # discards sibling delivery during the pre-identity window.
    own_id = _get_worker_id()
    if source_worker and source_worker != "unknown" and source_worker == own_id:
        return

    # Duplicate suppression (bounded + TTL): collapse re-deliveries and our
    # own pre-identity echoes that the ``sw`` guard above cannot catch.
    # The id is recorded at publish time by the sending worker and here on
    # first sight; a second sighting is dropped.  Legacy payloads without an
    # id opt out so mixed-version workers keep interoperating.
    event_id = payload.get("id", "")
    if event_id and _cross_worker_dedupe.is_duplicate(event_id):
        logger.debug("Cross-worker: dropping duplicate event %s", event_id)
        return

    event_type: str = payload.get("t", "")
    event_data: dict = payload.get("d", {})
    user_ids: list = payload.get("u", [])

    if not event_type or not user_ids:
        return

    # Monotonic delivery guard. The publisher stamps each envelope with the
    # event's creation time; a re-delivered/queued older event must not be
    # fanned out after a newer revision of the same resource was applied on
    # this node. Security revocations are exempt (see the helper above), and
    # envelopes without a usable stamp keep legacy mixed-version behaviour.
    #
    # The guard is applied PER RECIPIENT: this worker receives every event on
    # the shared bus, including events for users with no socket here, so a
    # single resource-wide watermark would let one recipient's newer delivery
    # drop another recipient's older (but never-seen) one. ``filter_stale``
    # returns only the recipients that are not stale for their own stream.
    order_key = _cross_worker_order_key(event_type, event_data)
    if order_key is not None:
        filter_stale = getattr(_cross_worker_dedupe, "filter_stale", None)
        if callable(filter_stale):
            fresh_recipients = cast(
                list, filter_stale(order_key, payload.get("ts"), user_ids)
            )
            if len(fresh_recipients) != len(user_ids):
                logger.debug(
                    "Cross-worker: dropping stale delivery %s for %s (%d/%d recipients)",
                    event_id,
                    order_key,
                    len(user_ids) - len(fresh_recipients),
                    len(user_ids),
                )
                if not fresh_recipients:
                    return
                user_ids = fresh_recipients
        elif _cross_worker_dedupe.is_stale(order_key, payload.get("ts")):
            logger.debug(
                "Cross-worker: dropping stale delivery %s for %s", event_id, order_key
            )
            return

    # The publisher carries the authoritative routing scope in its own
    # envelope field because ``d`` is not required to duplicate it. Pass it
    # through to the dispatcher so the intent gate uses the real scope; a
    # legacy payload without the field keeps the data-derived fallback.
    #
    # A payload that HAS a scope field but with a malformed shape must be
    # dropped, not silently downgraded to the legacy data fallback: that
    # would let a crafted/partial envelope re-infer a friendlier scope from
    # attacker-influenced ``d`` and slip past the intent gate. Absence of the
    # field is the only condition that permits inference.
    if "scope" in payload:
        envelope_scope = payload["scope"]
        if not (isinstance(envelope_scope, (list, tuple)) and len(envelope_scope) == 2):
            logger.warning("Cross-worker: dropping event with malformed scope")
            return
        has_scope = True
    else:
        envelope_scope = None
        has_scope = False

    if _dispatcher is not None:
        try:
            if has_scope:
                await _dispatcher.dispatch_remote_event(
                    event_type, event_data, user_ids, scope=envelope_scope
                )
            else:
                await _dispatcher.dispatch_remote_event(
                    event_type, event_data, user_ids
                )
        except Exception:
            logger.debug(
                "Failed to dispatch remote event %s to %d users",
                event_type,
                len(user_ids),
            )


def _jittered_backoff(ceiling: float, rng: Any = None) -> float:
    """Return a full-jitter reconnect delay in ``[0, ceiling]``.

    Every API node runs the cross-worker listener with the same backoff
    schedule, so a broker restart or failover dropped them all at the same
    instant and the unjittered exponential retry brought the whole fleet back
    on the same ticks -- the recovery itself then hammers the broker. A
    uniform draw decorrelates the herd while the caller's exponential ceiling
    (and its hard cap) still bounds how often one node retries.

    ``rng`` is injectable so tests can pin the schedule; production uses the
    module-level ``random``.
    """
    generator = rng if rng is not None else random
    return float(generator.uniform(0.0, max(0.0, float(ceiling))))


async def _cross_worker_poll_loop() -> None:
    """Background asyncio task: poll a **dedicated** Valkey pub/sub
    connection for cross-worker events.

    A separate GlideClient is created so subscribing does not put the
    shared client into subscriber mode.

    If the dedicated connection drops, the outer retry loop reconnects
    with exponential backoff (1 s → 60 s cap).  Backoff resets after
    ~60 s of healthy polls.
    """
    import utils.config as config

    valkey_cfg = config.get("valkey") or config.get("redis") or {}
    if not valkey_cfg.get("enabled", False):
        logger.info("Cross-worker listener: Valkey disabled — skipping")
        return

    key_prefix = valkey_cfg.get("key_prefix", "plexichat:")
    full_channel = f"{key_prefix}{_CROSS_WORKER_CHANNEL}"

    backoff_sec = _INITIAL_BACKOFF_SEC
    dead_recorded = False  # only fire one "dead" event per reconnection cycle

    async def _delay_and_backoff() -> None:
        """Sleep for ``backoff_sec`` then double it (capped).

        When backoff reaches the cap the worker is effectively dead
        — record a ``dead`` event so operators can investigate.
        """
        nonlocal backoff_sec, dead_recorded
        prev = backoff_sec
        _update_listener_status("reconnecting", backoff_sec=backoff_sec)
        # Jitter the actual wait so sibling nodes do not retry (and
        # resubscribe) in lockstep after a shared broker outage. The
        # ``backoff_sec`` ceiling itself stays deterministic for health
        # reporting and the cap checks below.
        await asyncio.sleep(_jittered_backoff(min(backoff_sec, _MAX_BACKOFF_SEC)))
        backoff_sec = min(backoff_sec * 2, _MAX_BACKOFF_SEC)
        _update_listener_status("reconnecting", backoff_sec=backoff_sec)
        if prev >= _MAX_BACKOFF_SEC and backoff_sec >= _MAX_BACKOFF_SEC:
            if not dead_recorded:
                dead_recorded = True
                _record_system_alert(
                    "dead", {"backoff_sec": backoff_sec}, severity="error"
                )

    while not _cross_worker_stop.is_set():
        pubsub_client = _create_pubsub_client(valkey_cfg)
        if pubsub_client is None:
            await _delay_and_backoff()
            continue

        # Subscribe on the dedicated connection.
        try:
            pubsub_client.subscribe({full_channel})
            logger.info(
                "Cross-worker listener subscribed to channel '%s'",
                full_channel,
            )
            _update_listener_status("connected", backoff_sec=backoff_sec, poll_count=0)
            _record_system_alert(
                "connected", {"channel": full_channel, "backoff_sec": backoff_sec}
            )
            dead_recorded = False  # reset on successful reconnect
        except Exception as e:
            logger.warning("Cross-worker listener subscribe failed: %s", e)
            _close_pubsub_client(pubsub_client)
            await _delay_and_backoff()
            continue

        poll_count = 0
        healthy_polls = 0
        reconnect = False
        # C7: use the running loop's clock. asyncio.get_event_loop() is
        # deprecated when no loop is running (3.10+) and can hand back a
        # detached loop; this poll loop always runs inside the serving
        # loop, so get_running_loop() is the correct clock source.
        last_heartbeat = asyncio.get_running_loop().time()

        try:
            while not _cross_worker_stop.is_set():
                msg = pubsub_client.try_get_pubsub_message()
                if msg is not None:
                    # GLIDE's PubSubMsg carries the payload in ``message``;
                    # reading only ``payload`` (or falling back to the repr)
                    # made the bounded envelope decoder reject every event.
                    raw = _pubsub_message_text(msg)
                    if raw is None:
                        logger.debug("Cross-worker: unreadable pub/sub payload")
                    else:
                        try:
                            await _handle_cross_worker_message(raw)
                        except Exception:
                            logger.debug("Cross-worker: failed to handle message")
                else:
                    await asyncio.sleep(_POLL_INTERVAL_SEC)

                poll_count += 1
                healthy_polls += 1

                # Reset backoff after a sustained healthy stretch.
                if healthy_polls >= _BACKOFF_RESET_AFTER_POLLS:
                    backoff_sec = _INITIAL_BACKOFF_SEC
                    healthy_polls = 0

                # Record a periodic heartbeat alert so operators can see
                # healthy worker activity in the Alerts tab timeline.
                # C7: same running-loop clock as above (see comment at
                # last_heartbeat); never the deprecated get_event_loop().
                now = asyncio.get_running_loop().time()
                if now - last_heartbeat >= _HEARTBEAT_ALERT_INTERVAL_SEC:
                    last_heartbeat = now
                    _record_system_alert(
                        "heartbeat",
                        {"poll_count": poll_count, "backoff_sec": backoff_sec},
                    )

                if poll_count % _HEARTBEAT_INTERVAL_POLLS == 0:
                    _update_listener_status(
                        "connected",
                        backoff_sec=backoff_sec,
                        poll_count=poll_count,
                    )
                    logger.debug("Cross-worker listener alive (%d polls)", poll_count)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            reconnect = True
            _record_system_alert(
                "disconnected",
                {"error": str(e), "backoff_sec": backoff_sec, "poll_count": poll_count},
                severity="warning",
            )
            logger.warning(
                "Cross-worker listener disconnected: %s — reconnecting in %.1fs",
                e,
                min(backoff_sec, _MAX_BACKOFF_SEC),
            )
        finally:
            _close_pubsub_client(pubsub_client)

        if _cross_worker_stop.is_set():
            break
        if reconnect:
            _update_listener_status(
                "disconnected", backoff_sec=backoff_sec, poll_count=poll_count
            )
            await _delay_and_backoff()

    _update_listener_status("disconnected")
    _cross_worker_stop.clear()
    _record_system_alert("stopped", {"poll_count": -1})
    logger.info("Cross-worker listener stopped")


def _create_pubsub_client(valkey_cfg: dict) -> Any | None:
    """Create a standalone GlideClient just for pub/sub.

    Returns None if valkey-glide-sync is unavailable or the
    connection fails.
    """
    try:
        import importlib

        glide_sync = importlib.import_module("glide_sync")
        GlideClient = glide_sync.GlideClient
        GlideClientConfiguration = glide_sync.GlideClientConfiguration
        NodeAddress = glide_sync.NodeAddress
        ServerCredentials = glide_sync.ServerCredentials
    except ImportError:
        logger.info("Cross-worker listener: valkey-glide-sync not available — skipping")
        return None

    host = valkey_cfg.get("host", "localhost")
    try:
        port = int(valkey_cfg.get("port", 6379))
    except (TypeError, ValueError):
        port = 6379
    password = valkey_cfg.get("password", "") or None
    use_tls = valkey_cfg.get("ssl", False)
    try:
        db = int(valkey_cfg.get("db", 0))
    except (TypeError, ValueError):
        db = 0

    client = None
    try:
        kwargs: dict = {
            "addresses": [NodeAddress(host, port)],
            "use_tls": use_tls,
        }
        if password:
            kwargs["credentials"] = ServerCredentials(password)
        kwargs["database_id"] = db
        kwargs["request_timeout"] = _GLIDE_REQUEST_TIMEOUT_MS

        glide_config = GlideClientConfiguration(**kwargs)
        client = GlideClient.create(glide_config)
        client.ping()
        return client
    except Exception as e:
        logger.warning("Cross-worker listener: dedicated client failed: %s", e)
        # A handle that was created but never passed its liveness probe still
        # owns sockets and driver threads. The poll loop retries indefinitely
        # during a broker outage, so dropping it here leaked one client per
        # attempt; release it before backing off.
        if client is not None:
            _close_pubsub_client(client)
        return None


def _close_pubsub_client(client: Any) -> None:
    """Close a dedicated pubsub client, swallowing all errors."""
    try:
        client.close()
    except Exception as close_error:
        # Shutdown continues; the reason is still worth recording.
        logger.debug(f"websocket broadcast client close failed: {close_error}")


async def start_cross_worker_listener() -> None:
    """Start the background task that listens for cross-worker events."""
    global _cross_worker_task, _cross_worker_stop

    if not _setup_complete:
        logger.debug("Cross-worker listener: WebSocket not set up — skipping")
        return

    if _cross_worker_task is not None and not _cross_worker_task.done():
        logger.debug("Cross-worker listener already running")
        return

    _cross_worker_stop.clear()
    _update_listener_status("disconnected")
    _record_system_alert("started")
    _cross_worker_task = asyncio.create_task(_cross_worker_poll_loop())
    logger.info("Cross-worker listener started")


async def stop_cross_worker_listener() -> None:
    """Gracefully stop the cross-worker listener."""
    global _cross_worker_task, _cross_worker_stop

    _cross_worker_stop.set()

    task = _cross_worker_task
    if task is not None and not task.done():
        try:
            task.cancel()
            await task
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.debug("Cross-worker listener stop error: %s", e)
    _cross_worker_task = None
    _update_listener_status("disabled")
    logger.info("Cross-worker listener stopped")


def get_poll_tuning() -> dict:
    """Return the current poll-loop tuning constants.

    These values are read live from the running poll loop (via module
    globals) and can be changed at runtime with ``update_poll_tuning``.
    """
    return {
        "poll_interval_sec": _POLL_INTERVAL_SEC,
        "heartbeat_interval_polls": _HEARTBEAT_INTERVAL_POLLS,
        "max_backoff_sec": _MAX_BACKOFF_SEC,
        "backoff_reset_after_polls": _BACKOFF_RESET_AFTER_POLLS,
        "initial_backoff_sec": _INITIAL_BACKOFF_SEC,
        "glide_request_timeout_ms": _GLIDE_REQUEST_TIMEOUT_MS,
        "heartbeat_alert_interval_sec": _HEARTBEAT_ALERT_INTERVAL_SEC,
    }


def update_poll_tuning(updates: dict) -> dict:
    """Hot-reload poll-loop tuning constants at runtime.

    Only the keys present in ``updates`` are changed; omitted keys
    keep their current value.  Returns the full tuning dict after
    the update.  Validation: each value must be a positive number;
    invalid keys are silently ignored.

    Safe to call from any thread — C{*ylon} GIL makes assignments
    to these simple types atomic.
    """
    global _POLL_INTERVAL_SEC, _HEARTBEAT_INTERVAL_POLLS, _GLIDE_REQUEST_TIMEOUT_MS
    global _MAX_BACKOFF_SEC, _BACKOFF_RESET_AFTER_POLLS, _INITIAL_BACKOFF_SEC
    global _HEARTBEAT_ALERT_INTERVAL_SEC

    _ALLOWED_KEYS = {
        "poll_interval_sec",
        "heartbeat_interval_polls",
        "max_backoff_sec",
        "backoff_reset_after_polls",
        "initial_backoff_sec",
        "glide_request_timeout_ms",
        "heartbeat_alert_interval_sec",
    }

    _INT_KEYS = {
        "heartbeat_interval_polls",
        "backoff_reset_after_polls",
        "glide_request_timeout_ms",
    }

    for key, value in updates.items():
        if key not in _ALLOWED_KEYS:
            logger.debug("update_poll_tuning: unknown key '%s'", key)
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            logger.debug("update_poll_tuning: invalid value for '%s': %s", key, value)
            continue
        if isinstance(value, float):
            if not math.isfinite(value) or value <= 0:
                logger.debug(
                    "update_poll_tuning: invalid value for '%s': %s", key, value
                )
                continue
            if key in _INT_KEYS and not value.is_integer():
                logger.debug(
                    "update_poll_tuning: integer value required for '%s': %s",
                    key,
                    value,
                )
                continue
        elif value <= 0:
            logger.debug("update_poll_tuning: invalid value for '%s': %s", key, value)
            continue

        if key == "poll_interval_sec":
            _POLL_INTERVAL_SEC = float(value)
        elif key == "heartbeat_interval_polls":
            _HEARTBEAT_INTERVAL_POLLS = int(value)
        elif key == "max_backoff_sec":
            _MAX_BACKOFF_SEC = float(value)
        elif key == "backoff_reset_after_polls":
            _BACKOFF_RESET_AFTER_POLLS = int(value)
        elif key == "initial_backoff_sec":
            _INITIAL_BACKOFF_SEC = float(value)
        elif key == "glide_request_timeout_ms":
            _GLIDE_REQUEST_TIMEOUT_MS = int(value)
        elif key == "heartbeat_alert_interval_sec":
            _HEARTBEAT_ALERT_INTERVAL_SEC = float(value)

        logger.info("Cross-worker tuning updated: %s = %s", key, value)

    return get_poll_tuning()
