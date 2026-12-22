"""
Gateway endpoint - WebSocket endpoint handler.
"""

import asyncio
import time
from typing import Tuple, Optional, Any, Dict, TYPE_CHECKING

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

import src.api as api
import utils.logger as logger

from .opcodes import GatewayOpcode, GatewayCloseCode, get_close_message
from .connection import Connection, ConnectionState
from .handlers import OpcodeHandler
from .session import ConnectionCapacityExceeded
from .boundaries import (
    bounded_resume_sequence,
    decode_gateway_frame,
    validate_parsed_structure,
)
from .compression import (
    is_compressed,
    decompress_payload_async,
    CompressionError,
)
from .frames import FrameLimitExceeded, enforce_frame_size

if TYPE_CHECKING:
    from .dispatcher import GatewayDispatcher


router = APIRouter()

# H2 follow-up: periodically sweep signaling connections whose media plane
# went silent past the idle threshold. Runs once per process, started lazily
# alongside the per-connection heartbeat/cleanup tasks.
VOICE_SWEEP_INTERVAL_SECONDS = 60.0
_voice_sweeper_task: Optional[asyncio.Task] = None

#: Upper bound on how long an accepted socket may stay unauthenticated.
#:
#: The pre-authentication connection cap (``SessionManager``) only bounds how
#: MANY anonymous sockets exist; it does not bound how LONG one is held. An
#: unauthenticated peer that never sends IDENTIFY/RESUME can keep a socket
#: alive forever by answering heartbeats, pinning a ``Connection``, its batch
#: queue and its heartbeat task, and permanently consuming worker capacity.
#: The gateway protocol makes IDENTIFY/RESUME the first real frame after
#: HELLO, so this window is far above any legitimate handshake.
IDENTIFY_TIMEOUT_SECONDS = 60.0


def _identify_deadline_exceeded(
    connection: Connection, now: Optional[float] = None
) -> bool:
    """Whether a still-unauthenticated socket has outlived its IDENTIFY window.

    Only the pre-auth hold is bounded: an authenticated (READY) socket is a
    legitimate long-lived session and is never closed by this deadline.
    """
    if connection.is_authenticated:
        return False
    current = time.monotonic() if now is None else now
    return current - connection.connected_at >= IDENTIFY_TIMEOUT_SECONDS


async def _voice_stale_connection_sweeper() -> None:
    """Periodically disconnect orphaned voice signaling connections.

    The core sweep only tears down signaling (SFU leave + token revoke);
    it knows nothing about the ``voice_states`` row ``join_channel``
    wrote or the leave frame peers need to clear their roster. Run the
    same guarded cleanup the last-socket drop uses for every swept user
    so the orphaned membership is also left and fanned out -- otherwise
    the ghost row blocks a same-channel rejoin and peers keep showing
    the departed user indefinitely.
    """
    while True:
        try:
            from src.core.voice import signaling

            swept = await signaling.sweep_stale_connections()
            if swept:
                logger.info(f"Voice stale-connection sweep disconnected users: {swept}")
                for user_id in swept:
                    # Per-user isolation: signaling is already gone, so
                    # a cleanup failure skipped here is never re-swept.
                    try:
                        await _cleanup_voice_connection(user_id)
                    except Exception as e:
                        logger.debug(f"Voice cleanup for swept user {user_id}: {e}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"Voice stale-connection sweep failed: {e}")
        await asyncio.sleep(VOICE_SWEEP_INTERVAL_SECONDS)


def _ensure_voice_sweeper_task() -> None:
    """Start the shared voice sweeper task if it is not already running."""
    global _voice_sweeper_task
    if _voice_sweeper_task is None or _voice_sweeper_task.done():
        _voice_sweeper_task = asyncio.create_task(_voice_stale_connection_sweeper())


async def _dispatch_voice_leave(user_id: int, channel_id: Any, state: Any) -> None:
    """Fan out the "user left voice" frame for an abrupt socket drop.

    Reuses the opcode handler's dispatch helper so the audience is the
    same channel-viewer set (with the block filter and the dispatcher's
    live channel gate) an explicit VOICE_DISCONNECT would reach.
    Best-effort: a dispatch failure never undoes the teardown above.
    """
    try:
        from types import SimpleNamespace

        from .handlers.voice import VoiceHandler

        # Normalize to the fields the dispatch helper reads so a bare
        # snapshot namespace (tests / older state shapes) cannot raise.
        dispatch_state = SimpleNamespace(
            channel_id=channel_id,
            self_mute=bool(getattr(state, "self_mute", False)),
            self_deaf=bool(getattr(state, "self_deaf", False)),
            server_mute=bool(getattr(state, "server_mute", False)),
            server_deaf=bool(getattr(state, "server_deaf", False)),
        )
        servers_module = _get_modules()[4]
        await VoiceHandler(servers_module)._dispatch_voice_state_update(
            user_id=user_id,
            channel_id_for_recipients=channel_id,
            event_channel_id=None,
            voice_state=dispatch_state,
        )
    except Exception as e:
        logger.debug(f"Voice leave dispatch for user {user_id}: {e}")


async def _cleanup_voice_connection(user_id: int) -> None:
    """Clean up voice connection when WebSocket disconnects.

    Signaling teardown alone is incomplete: ``voice.join_channel`` also
    wrote a ``voice_states`` row (channel membership, user-limit slot),
    and only the explicit VOICE_DISCONNECT opcode removed it. An abrupt
    socket drop -- tab crash/close, network loss, heartbeat timeout --
    sent no such opcode, so the last-socket cleanup left a ghost row:
    the user stayed listed in the channel and, worse, a same-channel
    rejoin after RESUME raised ``UserAlreadyInChannelError`` because
    ``join_channel`` saw the stale row and refused. Mirror the opcode
    handler's two-step teardown here, guarded by the membership
    snapshotted BEFORE signaling teardown (channel + ``joined_at``):
    if the user rejoined elsewhere while the SFU leave was in flight,
    the live row is a different membership and must survive.
    """
    try:
        from src.core import voice
        from src.core.voice import signaling

        expected_channel_id: Any = None
        expected_joined_at: Any = None
        expected_state: Any = None
        have_expected_state = False
        try:
            state = voice.get_voice_state(user_id)
            if state is not None:
                expected_channel_id = state.channel_id
                expected_joined_at = state.joined_at
                expected_state = state
                have_expected_state = True
        except Exception as e:
            logger.debug(f"Voice state snapshot for user {user_id}: {e}")

        try:
            await signaling.disconnect_voice_async(user_id)
        except Exception as e:
            logger.debug(f"Voice signaling cleanup for user {user_id}: {e}")

        if have_expected_state:
            try:
                current = voice.get_voice_state(user_id)
                if (
                    current is not None
                    and current.channel_id == expected_channel_id
                    and current.joined_at == expected_joined_at
                ):
                    voice.leave_channel(user_id)
                    # DB/signaling teardown is only half the cleanup:
                    # peers still hold this user in their channel roster
                    # until they receive the leave frame the explicit
                    # VOICE_DISCONNECT handler sends. Fan the snapshot
                    # out (null event channel = "left") so an abrupt
                    # drop clears peer rosters too. Skipped when the
                    # guard above refused the leave (raced rejoin): the
                    # live membership is a different one and must not be
                    # announced as departed.
                    await _dispatch_voice_leave(
                        user_id, expected_channel_id, expected_state
                    )
            except Exception as e:
                logger.debug(f"Voice channel leave for user {user_id}: {e}")
        logger.debug(f"Cleaned up voice connection for user {user_id}")
    except Exception as e:
        logger.debug(f"Voice cleanup for user {user_id}: {e}")


async def _dispatch_offline_presence(
    user_id: int,
    presence_module: Optional[Any],
    dispatcher: "GatewayDispatcher",
    session_manager: Optional[Any] = None,
) -> None:
    """Dispatch offline presence to friends and server members when user disconnects.

    The caller MUST unregister this connection from the session manager BEFORE
    invoking this function, so the remaining-connection count reflects only the
    user's OTHER live connections.
    """
    try:
        import src.api as api

        # CORRECTNESS FIX: a user with several tabs/connections must only go
        # offline once their LAST connection drops. This connection has
        # already been unregistered by the caller, so any remaining count
        # means at least one other active connection exists and we must stay
        # online. Evaluating the count AFTER removal removes the concurrent-
        # close race where two tabs each saw the other still registered and
        # neither dispatched the offline transition.
        if session_manager is not None:
            try:
                if session_manager.get_user_connection_count(user_id) > 0:
                    logger.debug(
                        f"User {user_id} still has active connections; staying online"
                    )
                    return
            except Exception as e:
                logger.debug(
                    f"Failed to check remaining connections for user {user_id}: {e}"
                )

        # CORRECTNESS FIX: mark OFFLINE unconditionally BEFORE any target
        # fan-out logic. Previously an early return for users with no
        # presence targets (no friends / no shared servers) skipped the DB
        # update entirely, leaving the persisted status stuck on a live
        # value after disconnect.
        if presence_module:
            try:
                from starlette.concurrency import run_in_threadpool

                from src.core.presence.models import UserStatus

                await run_in_threadpool(
                    presence_module.set_status, user_id, UserStatus.OFFLINE
                )
            except Exception as e:
                logger.debug(f"Failed to persist offline status for {user_id}: {e}")

            # Lightweight reconciliation: even if the DB write failed above,
            # drop any stale membership from the Valkey online-users index so
            # ghost entries cannot survive a last-connection close.
            try:
                from src.core.database import get_valkey_client, valkey_available

                if valkey_available():
                    client = get_valkey_client()
                    if client:
                        client.srem("presence:online_users", str(user_id))
            except Exception as e:
                logger.debug(f"Valkey presence reconciliation failed: {e}")

        # Temporary-invite enforcement (Agent 16 F9): once the user's LAST
        # connection drops, revoke any membership granted by a temporary
        # invite unless the member was granted a role. Best-effort so a
        # failure here can never break the disconnect path.
        try:
            servers_module = api.get_servers()
            if servers_module and hasattr(servers_module, "purge_temporary_members"):
                from starlette.concurrency import run_in_threadpool

                await run_in_threadpool(servers_module.purge_temporary_members, user_id)
        except Exception as e:
            logger.debug(f"Temporary-member purge failed for {user_id}: {e}")

        # Collect all user IDs who should receive this presence update
        target_user_ids = set()

        # Add friends
        relationships = api.get_relationships()
        if relationships:
            try:
                friend_ids = relationships.get_friend_ids(user_id)
                if friend_ids:
                    target_user_ids.update(friend_ids)
            except Exception as friend_error:
                logger.debug(f"presence broadcast friend lookup failed: {friend_error}")

        # Add server members (users in shared servers) - Optimized single query
        servers = api.get_servers()
        if servers:
            try:
                shared_member_ids = servers.get_all_shared_member_ids(user_id)
                if shared_member_ids:
                    target_user_ids.update(shared_member_ids)
            except Exception as e:
                logger.debug(
                    f"Failed to get shared server members for offline presence: {e}"
                )

        # Remove self for safety
        target_user_ids.discard(user_id)

        # Filter out blocked users
        if relationships:
            try:
                blocked_ids = relationships.get_all_blocked_ids(user_id)
                for bid in blocked_ids:
                    try:
                        target_user_ids.discard(int(bid))
                    except (ValueError, TypeError):
                        continue
            except Exception as member_error:
                logger.debug(
                    f"presence broadcast member enumeration failed: {member_error}"
                )
                # FAIL CLOSED: the two-way block set is authoritative. Without
                # it no recipient is proven safe, so withhold offline presence
                # entirely rather than deliver it to a blocked pair.
                target_user_ids.clear()

        # Clear typing indicators and dispatch TYPING_STOP events to the
        # channel members who were actually able to see the typing
        # (CORRECTNESS FIX: previously the stop went to every friend and
        # shared-server member, leaking presence outside the channel).
        if presence_module:
            try:
                typing_channels = presence_module.clear_all_typing(user_id)
                if typing_channels:
                    from src.core.events.models import Event
                    from src.core.events.types import EventType
                    from src.api.websocket.handlers.presence import (
                        _get_channel_recipients,
                        invalidate_typing_audience_cache,
                    )

                    # A disconnect is a presence transition: drop warm typing
                    # audiences so the TYPING_STOP fan-out below resolves the
                    # current viewer set instead of replaying a stale one.
                    invalidate_typing_audience_cache()

                    # Dispatch TYPING_STOP for each channel in parallel
                    tasks = []
                    for channel_id in typing_channels:
                        from starlette.concurrency import run_in_threadpool

                        recipients, server_id = await run_in_threadpool(
                            _get_channel_recipients, user_id, channel_id
                        )
                        if not recipients:
                            continue
                        event = Event(
                            event_type=EventType.TYPING_STOP,
                            data={
                                "channel_id": str(channel_id),
                                "user_id": str(user_id),
                            },
                            server_id=server_id,
                            channel_id=channel_id,
                        )
                        tasks.append(dispatcher.dispatch_event(event, list(recipients)))

                    if tasks:
                        await asyncio.gather(*tasks, return_exceptions=True)
                    logger.debug(
                        f"Cleared typing for user {user_id} in {len(typing_channels)} channels"
                    )
            except Exception as e:
                logger.debug(f"Failed to clear typing on disconnect: {e}")

        # The audience above is a snapshot resolved at disconnect time. Re-check
        # every recipient LIVE before sending this scope-less frame.
        from src.api.routes.presence import _presence_recipients_live_authorized

        target_user_ids = _presence_recipients_live_authorized(user_id, target_user_ids)
        if not target_user_ids:
            return

        # Dispatch presence update to all relevant users
        from src.core.events.models import Event
        from src.core.events.types import EventType

        event = Event(
            event_type=EventType.PRESENCE_UPDATE,
            data={
                "user_id": str(user_id),
                "status": "offline",
                "custom_status": None,
                "custom_emoji": None,
            },
        )
        # Cross-node fan-out: EventManager.dispatch() is the ONLY path that
        # publishes to the cross-worker Valkey channel. The direct dispatcher
        # call reached just this process's sockets, so a friend connected to
        # a sibling node kept seeing the disconnected user as online. The
        # gateway dispatcher is registered as a critical subscriber, so
        # routing via the manager still delivers locally exactly once.
        from src.core import events as events_module

        if events_module.is_setup():
            events_module.dispatch(event, user_ids=list(target_user_ids))
        else:
            # Standalone/test scaffolding without the events manager keeps
            # the historical local-only behaviour.
            await dispatcher.dispatch_event(event, list(target_user_ids))
        logger.debug(
            f"Dispatched offline presence for user {user_id} to {len(target_user_ids)} users"
        )
    except Exception as e:
        logger.debug(f"Failed to dispatch offline presence: {e}")


def _get_modules() -> Tuple[Any, Any, Optional[Any], Optional[Any], Optional[Any]]:
    """Get module references from the websocket package."""
    from . import (
        get_session_manager,
        get_dispatcher,
        get_auth_module,
        get_presence_module,
        get_servers_module,
    )

    return (
        get_session_manager(),
        get_dispatcher(),
        get_auth_module(),
        get_presence_module(),
        get_servers_module(),
    )


@router.websocket("/gateway")
async def gateway_endpoint(websocket: WebSocket) -> None:
    """
    WebSocket gateway endpoint.

    Handles the full connection lifecycle:
    1. Accept connection
    2. Send HELLO with heartbeat interval
    3. Wait for IDENTIFY or RESUME
    4. Handle messages until disconnect
    """
    # Detect if this is a secure self-test connection
    # Uses centralized validation (is_local + hmac.compare_digest)
    is_selftest = api.is_self_test_request(websocket)

    # CSWSH defense: validate the Origin (and any handshake token) BEFORE the
    # ASGI upgrade. A cross-site page must never obtain an accepted gateway
    # socket, even though IDENTIFY still carries the authoritative ticket.
    from .handshake import HandshakeRejected, close_reason, validate_handshake

    try:
        validate_handshake(websocket, is_selftest=is_selftest)
    except HandshakeRejected as exc:
        # A flood of throttled handshakes must not amplify into a log flood;
        # keep rejections that are purely rate-limiting at debug level.
        from .handshake import HANDSHAKE_THROTTLE_CLOSE_CODE

        if exc.close_code == HANDSHAKE_THROTTLE_CLOSE_CODE:
            logger.debug(f"Throttling gateway handshake: {exc.reason}")
        else:
            logger.warning(f"Rejecting gateway handshake: {exc.reason}")
        try:
            await websocket.close(code=exc.close_code, reason=close_reason(exc))
        except Exception as close_error:
            logger.debug(f"websocket handshake rejection close failed: {close_error}")
        return

    await websocket.accept()

    # A draining worker is about to close every gateway socket and exit (see
    # ``PlexichatServer._drain_and_stop``). Readiness already answers 503 so a
    # load balancer can take this node out of rotation, but a sticky session
    # (or a health check that has not failed yet) can still land a reconnect
    # here -- and a RESUME would migrate the session's ownership onto a
    # process that exits moments later. Refuse the socket before it is
    # registered, with the retry-able SERVER_SHUTDOWN code the drain uses for
    # existing connections, so the client reconnects (and resumes) on a
    # healthy sibling.
    from src.server.drain import is_draining

    if is_draining():
        logger.info("Gateway draining; refusing new connection")
        try:
            await websocket.close(
                code=int(GatewayCloseCode.SERVER_SHUTDOWN),
                reason=get_close_message(GatewayCloseCode.SERVER_SHUTDOWN),
            )
        except Exception as close_error:
            logger.debug(f"draining gateway rejection close failed: {close_error}")
        return

    session_manager, dispatcher, auth_module, presence_module, servers_module = (
        _get_modules()
    )

    connection_id = session_manager.generate_connection_id()
    connection = Connection(
        websocket=websocket,
        connection_id=connection_id,
        heartbeat_interval_ms=session_manager.heartbeat_interval_ms,
    )
    # Store is_selftest on connection for handlers to use
    connection.is_selftest = is_selftest
    # Coalesce the burst of frames a live socket emits (HELLO, ACKs, event
    # fan-out, resume replay) through one bounded queue + one flush task.
    connection.enable_batching()

    try:
        session_manager.add_connection(connection)
    except ConnectionCapacityExceeded:
        # Fail closed at the public boundary: a worker at its hard connection
        # ceiling refuses the socket instead of pinning an untracked batch
        # queue and heartbeat task for it. Nothing was registered, so drop the
        # batcher we just enabled and close with a retry-able code.
        await connection.stop_batching()
        logger.warning("Gateway worker at connection capacity; refusing socket")
        try:
            await websocket.close(
                code=int(GatewayCloseCode.RATE_LIMITED),
                reason=get_close_message(GatewayCloseCode.RATE_LIMITED),
            )
        except Exception as close_error:
            logger.debug(f"capacity rejection close failed: {close_error}")
        return
    connection.state = ConnectionState.CONNECTED

    handler = OpcodeHandler(
        session_manager=session_manager,
        auth_module=auth_module,
        presence_module=presence_module,
        servers_module=servers_module,
        dispatcher=dispatcher,
    )

    # C7: bind the *running* loop. asyncio.get_event_loop() is deprecated
    # when no loop is running (DeprecationWarning on 3.10+, detached-loop
    # risk on 3.12+ startup ordering) and could bind the dispatcher to the
    # wrong loop so events never dispatch. This coroutine always executes
    # inside the serving loop, so get_running_loop() is exact.
    dispatcher.set_event_loop(asyncio.get_running_loop())

    logger.debug(f"New gateway connection: {connection_id}")

    try:
        await dispatcher.send_hello(connection)

        heartbeat_task = asyncio.create_task(_heartbeat_monitor(connection, dispatcher))
        _ensure_voice_sweeper_task()

        try:
            await _message_loop(connection, handler, dispatcher)
        finally:
            heartbeat_task.cancel()
            try:
                await heartbeat_task
            except asyncio.CancelledError:
                pass

    except WebSocketDisconnect as e:
        logger.debug(f"Connection {connection_id} disconnected: code={e.code}")
    except Exception as e:
        logger.error(f"Gateway error for {connection_id}: {e}")
    finally:
        # Flush accepted frames before the socket is torn down, then stop the
        # flush task. This must happen before set_disconnected() so the writer
        # still considers the connection writable.
        await connection.flush_outbound()
        await connection.stop_batching()

        # CORRECTNESS FIX: unregister THIS connection from the session manager
        # BEFORE evaluating remaining connections for the offline transition.
        # Previously removal happened after _dispatch_offline_presence, so two
        # tabs closing concurrently both counted each other, both observed
        # count > 1 and neither marked the user offline. Removing first makes
        # the last real disconnect always see a zero remaining count.
        #
        # Capture the identified identity BEFORE the state transition.
        # ``is_authenticated`` requires ``state == READY``, so evaluating it
        # after ``set_disconnected()`` (or after ``_close_connection`` already
        # set DISCONNECTING on a timeout/protocol close) was ALWAYS false:
        # voice cleanup and the offline presence transition never ran for any
        # disconnect. ``user_id`` is only ever set by a successful
        # IDENTIFY/RESUME, so it is the durable fact the cleanup needs.
        disconnect_user_id = connection.user_id
        connection.set_disconnected()
        session_manager.remove_connection(connection_id)

        # Clean up voice connection when WebSocket disconnects. Voice
        # signaling is keyed per USER, not per socket, so only the LAST
        # socket may tear it down: this socket was just unregistered above,
        # and the shared-registry count still includes every other live
        # socket (other tabs here, or a RESUME target on a sibling worker).
        # Tearing voice down unconditionally let any one tab closing -- or a
        # superseded socket finally dropping after a cross-worker RESUME --
        # kill a call the user's remaining live socket is still in, the same
        # asymmetry the offline-presence guard below already avoids. If the
        # count cannot be proven, fail safe and leave voice alone; the
        # stale-connection sweeper reclaims truly orphaned signaling.
        if disconnect_user_id:
            remaining_connections: Optional[int] = None
            try:
                remaining_connections = session_manager.get_user_connection_count(
                    disconnect_user_id
                )
            except Exception as count_error:
                logger.debug(
                    f"Failed to count remaining connections for user "
                    f"{disconnect_user_id}: {count_error}"
                )
            if remaining_connections == 0:
                await _cleanup_voice_connection(disconnect_user_id)
            await _dispatch_offline_presence(
                disconnect_user_id,
                presence_module,
                dispatcher,
                session_manager=session_manager,
            )

        # Remove only this connection's artifact subscriptions. A user may
        # have several tabs, so do not clear the user's other subscriptions.
        try:
            from .artifacts import get_artifact_subscription_registry

            get_artifact_subscription_registry().unsubscribe_connection(
                connection_id, connection.user_id
            )
        except Exception as exc:
            logger.debug("Artifact subscription cleanup failed: %s", exc)

        # Remove only this connection's PlexiSum workbook subscriptions.
        try:
            from .sum import get_sum_subscription_registry

            get_sum_subscription_registry().unsubscribe_connection(
                connection_id, connection.user_id
            )
        except Exception as exc:
            logger.debug("Sum subscription cleanup failed: %s", exc)

        logger.debug(f"Connection {connection_id} cleaned up")


async def _message_loop(
    connection: Connection,
    handler: OpcodeHandler,
    dispatcher: "GatewayDispatcher",
) -> None:
    """Handle incoming messages."""
    while connection.state not in (
        ConnectionState.DISCONNECTING,
        ConnectionState.DISCONNECTED,
    ):
        # NOTE: no wait_for() around receive(). Cancelling a pending
        # ASGI receive on timeout can discard a message that was
        # already dequeued (IDENTIFY/HEARTBEAT frames racing the
        # deadline were silently lost, feeding spurious
        # SESSION_TIMED_OUT closes). Liveness is enforced by
        # _heartbeat_monitor instead, which closes dead connections
        # with SESSION_TIMED_OUT after missed heartbeats; that close
        # surfaces here as a disconnect message/exception.
        try:
            message = await connection.websocket.receive()
        except WebSocketDisconnect:
            return
        except Exception as e:
            logger.debug(f"Connection {connection.connection_id}: receive failed: {e}")
            return

        if message["type"] == "websocket.disconnect":
            return

        data: Optional[Dict[str, Any]] = None
        if "text" in message:
            # Enforce the byte ceiling on the raw payload BEFORE any decoding,
            # with a dedicated close code so clients can tell "too big" from
            # malformed JSON.
            text_data: str = message["text"]
            frame_bytes = text_data.encode("utf-8")
            try:
                enforce_frame_size(frame_bytes)
            except FrameLimitExceeded as exc:
                logger.warning(
                    f"Connection {connection.connection_id}: {exc}; "
                    f"closing with {int(exc.close_code)}"
                )
                await _close_connection(connection, exc.close_code)
                return
            try:
                data = decode_gateway_frame(frame_bytes)
            except ValueError as e:
                logger.warning(
                    f"Connection {connection.connection_id}: rejected frame: {e}"
                )
                await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
                return
        elif "bytes" in message:
            raw_bytes: bytes = message["bytes"]
            # Same pre-parse guard for binary frames (compressed or not), so a
            # zip bomb or oversized raw frame is rejected before decompression.
            try:
                enforce_frame_size(raw_bytes)
            except FrameLimitExceeded as exc:
                logger.warning(
                    f"Connection {connection.connection_id}: {exc}; "
                    f"closing with {int(exc.close_code)}"
                )
                await _close_connection(connection, exc.close_code)
                return
            if is_compressed(raw_bytes):
                try:
                    # Large frames inflate on a worker thread (zlib releases
                    # the GIL): a burst of them must not stall every other
                    # connection sharing this event loop.
                    data = await decompress_payload_async(raw_bytes)
                except CompressionError as e:
                    # Decompression errors here are size-limit violations
                    # (zip bomb), so use the same clear close code.
                    logger.warning(f"Connection {connection.connection_id}: {e}")
                    await _close_connection(
                        connection, GatewayCloseCode.MESSAGE_TOO_BIG
                    )
                    return
            else:
                # Same bounded decoder as the text transport: pre-parse byte
                # ceiling and nesting scan, UTF-8/JSON decode, object shape and
                # structural bound. A nesting bomb therefore closes with
                # DECODE_ERROR instead of escaping the loop as a RecursionError.
                try:
                    data = decode_gateway_frame(raw_bytes)
                except ValueError:
                    await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
                    return

            if data is None:
                await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
                return

        if data is None:
            continue

        # F6: frames must be JSON objects. A client sending ``[]``, ``42``
        # or a bare string previously reached ``data.get(...)`` and raised
        # AttributeError inside the receive loop instead of failing the
        # protocol handshake cleanly.
        if not isinstance(data, dict):
            logger.warning(
                f"Connection {connection.connection_id}: message is not a JSON object: {data!r:.200}"
            )
            await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
            return

        # Bound the decoded shape before any handler sees it. A small frame can
        # still describe a pathologically deep/wide object that blows up the
        # recursive snowflake stringifier or downstream fan-out.
        try:
            validate_parsed_structure(data)
        except ValueError as exc:
            logger.warning(
                f"Connection {connection.connection_id}: rejected frame structure: {exc}"
            )
            await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
            return

        opcode: Optional[Any] = data.get("op")
        payload: Optional[Any] = data.get("d")

        if opcode is None:
            logger.warning(
                f"Connection {connection.connection_id}: missing opcode in message: {data}"
            )
            await _close_connection(connection, GatewayCloseCode.DECODE_ERROR)
            return

        response_op: Optional[int]
        response_data: Optional[Dict[str, Any]]
        close_code: Optional[int]
        response_op, response_data, close_code = await handler.handle(
            connection, opcode, payload
        )

        if close_code is not None:
            await _close_connection(connection, close_code)
            return

        if response_op is not None:
            if response_op == GatewayOpcode.DISPATCH and response_data:
                event_type: Optional[Any] = response_data.get("t")
                event_data: Optional[Any] = response_data.get("d")
                seq: Optional[Any] = response_data.get("s")

                await connection.send_json(
                    {
                        "op": int(GatewayOpcode.DISPATCH),
                        "t": event_type,
                        "s": seq,
                        "d": connection.render_dispatch_data(event_data),
                    }
                )

                if event_type == "RESUMED":
                    try:
                        replay_seq = bounded_resume_sequence(
                            payload.get("seq", 0) if payload else 0
                        )
                    except ValueError:
                        replay_seq = 0
                    await dispatcher.replay_events(connection, replay_seq)
            elif response_op == GatewayOpcode.HEARTBEAT_ACK:
                await connection.send_json({"op": int(GatewayOpcode.HEARTBEAT_ACK)})
                # Record the ACK timestamp only after the frame is written, so
                # ``latency_ms`` reflects the real receive->send interval and
                # not two back-to-back clock reads (Agent 38 F7).
                connection.record_heartbeat_ack()
            elif response_op == GatewayOpcode.INVALID_SESSION:
                resumable: bool = (
                    response_data.get("d", False) if response_data else False
                )
                await connection.send_json(
                    {
                        "op": int(GatewayOpcode.INVALID_SESSION),
                        "d": resumable,
                    }
                )
            else:
                await connection.send_json(
                    {
                        "op": int(response_op),
                        "d": connection.render_dispatch_data(response_data),
                    }
                )


async def _heartbeat_monitor(
    connection: Connection, dispatcher: "GatewayDispatcher"
) -> None:
    """Monitor heartbeat and disconnect if missed."""
    interval = connection.heartbeat_interval_ms / 1000

    while connection.state not in (
        ConnectionState.DISCONNECTING,
        ConnectionState.DISCONNECTED,
    ):
        # An unauthenticated socket is also on an IDENTIFY deadline: wake at
        # whichever comes first so a peer that keeps heartbeating cannot hold
        # a pre-auth slot forever.
        delay = interval
        if not connection.is_authenticated:
            remaining = IDENTIFY_TIMEOUT_SECONDS - (
                time.monotonic() - connection.connected_at
            )
            delay = min(interval, max(remaining, 0.1))
        await asyncio.sleep(delay)

        if _identify_deadline_exceeded(connection):
            logger.debug(
                f"Connection {connection.connection_id} did not authenticate "
                f"within {IDENTIFY_TIMEOUT_SECONDS:.0f}s, disconnecting"
            )
            await _close_connection(connection, GatewayCloseCode.NOT_AUTHENTICATED)
            return

        if not connection.is_alive:
            connection.missed_heartbeats += 1
            if connection.missed_heartbeats >= 2:
                logger.debug(
                    f"Connection {connection.connection_id} missed heartbeats, disconnecting"
                )
                await _close_connection(connection, GatewayCloseCode.SESSION_TIMED_OUT)
                return


async def _close_connection(connection: Connection, close_code: int) -> None:
    """Close a connection with a specific code."""
    # Drain queued frames before the close handshake; otherwise a batched
    # frame could be attempted after the socket is already closed.
    await connection.flush_outbound()
    connection.set_disconnecting()
    try:
        await connection.websocket.close(
            code=close_code, reason=get_close_message(close_code)
        )
    except Exception as close_error:
        logger.debug(f"websocket gateway close failed: {close_error}")
    connection.set_disconnected()
