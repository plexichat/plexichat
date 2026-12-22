"""
Mixin providing WebSocket broadcast helpers for message events.

Encapsulates the fire-and-forget dispatch of MESSAGE_CREATE,
MESSAGE_UPDATE, and MESSAGE_DELETE events.

Events are built exclusively through the shared payload builders in
:mod:`src.core.events.message_events` so ID stringification, the
canonical ``server_id`` scope key (plus the legacy ``guild_id`` alias),
and routing/intent metadata stay uniform across every producer.
"""

import asyncio
from typing import Any, Iterable, Optional, Set, Tuple, cast

import utils.logger as logger


# --- Bounded registry for detached fan-out tasks -------------------------
#
# Every message write schedules its WebSocket fan-out as a detached task so
# the HTTP response never waits on recipient resolution or delivery. A bare
# ``asyncio.create_task`` there has no ceiling, no owner and no exception
# handling:
#
# * the loop keeps only a weak reference, so a task can be garbage-collected
#   mid-flight;
# * an exception escaping the coroutine is reported at collection time as
#   "Task exception was never retrieved" (the inner handlers cover expected
#   failures, but a cancellation race or a failure in the handler itself is
#   still lost);
# * a burst of writes arriving faster than the dispatcher can fan out spawns
#   one task each, so a slow dispatcher (large guild, slow peer, DB stall)
#   grows memory without limit.
#
# The registry below keeps strong references, reaps tasks in done callbacks
# (which also retrieves their result/exception), and sheds work past a hard
# cap: fan-out is best-effort -- the response is already committed and clients
# refetch -- so overload must not grow the process.
MAX_PENDING_BROADCAST_TASKS = 256
_pending_broadcast_tasks: Set["asyncio.Task"] = set()
_dropped_broadcast_tasks = 0


def pending_broadcast_tasks() -> int:
    """Number of in-flight message fan-out tasks (observability/tests)."""
    return len(_pending_broadcast_tasks)


def dropped_broadcast_tasks() -> int:
    """Number of fan-out tasks shed after the cap was reached (tests)."""
    return _dropped_broadcast_tasks


def _reap_broadcast_task(task: "asyncio.Task") -> None:
    """Done callback: drop the strong reference and retrieve the outcome."""
    _pending_broadcast_tasks.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.warning(f"Message broadcast task failed: {exc}")


def _spawn_broadcast(coro) -> bool:
    """Schedule detached fan-out work under the bounded registry.

    Returns False when the cap is reached and the work is shed.
    """
    global _dropped_broadcast_tasks
    if len(_pending_broadcast_tasks) >= MAX_PENDING_BROADCAST_TASKS:
        _dropped_broadcast_tasks += 1
        # Close the coroutine: leaving it un-awaited would emit a
        # "coroutine was never awaited" warning when it is collected.
        coro.close()
        if _dropped_broadcast_tasks == 1 or _dropped_broadcast_tasks % 100 == 0:
            logger.warning(
                "Message broadcast backlog at cap "
                f"({MAX_PENDING_BROADCAST_TASKS}); shed "
                f"{_dropped_broadcast_tasks} fan-out task(s) so far"
            )
        return False
    task = asyncio.create_task(coro)
    _pending_broadcast_tasks.add(task)
    task.add_done_callback(_reap_broadcast_task)
    return True


def _fanout_safe_message_body(response) -> dict:
    """Strip viewer-specific fields from a message body before fan-out.

    MESSAGE_CREATE / MESSAGE_UPDATE serializers build a single
    ``MessageResponse`` with a concrete viewer — the sender, editor or
    pinner — and the broadcast helper dumps that one body to *every* channel
    recipient. Several fields in that dump are resolved through the
    serializer's viewer window and must never cross that boundary:

    * ``poll_results`` / ``poll.total_votes``: ``get_results(viewer)`` returns
      per-option counts, the voter headcount and the viewer's own votes for
      AFTER_VOTE / AFTER_END polls. For a poll-bearing message the actor is
      usually the author, so the fan-out body hands every recipient the
      author's private results window.
    * ``status`` / ``read`` / ``read_by``: documented as "for the current
      user" — one viewer's delivery/read state is not another's.
    * reaction ``me`` flags: whether *that* viewer reacted, not the audience's.

    The HTTP response returned to the actor keeps its full viewer-specific
    fields; this helper only sanitizes the copy that goes on the wire to the
    many. Fail closed: unknown/oddly-shaped values are dropped rather than
    forwarded.
    """
    data = response.model_dump() if hasattr(response, "model_dump") else dict(response)

    # Poll results are viewer-scoped. The plain poll skeleton (question /
    # options) survives for UI continuity, but its totals are viewer-scoped
    # too — mirror the tombstone serializer's fail-closed treatment.
    data["poll_results"] = None
    poll = data.get("poll")
    if isinstance(poll, dict):
        poll["total_votes"] = None
        options = poll.get("options")
        if isinstance(options, list):
            for option in options:
                if isinstance(option, dict):
                    option["vote_count"] = None

    # Read state is "for the current user" (see MessageResponse field docs).
    data["read"] = False
    data["read_by"] = []
    data["status"] = None

    # AutoMod tombstone metadata carries ``automod_reason``. That value is
    # derived from the rule match -- the private offending body -- and this one
    # body is fanned out to every channels.view recipient, including moderators
    # denied messages.read. Strip it from the wire copy so an already-stored
    # legacy row (or a direct ``automod_remove_message`` caller) cannot leak the
    # private body either. The audit-log row keeps its own access-controlled
    # reason, so no audit data is lost; only this broadcast body is sanitized.
    # Fail closed: a serialized metadata blob cannot be field-stripped safely,
    # so drop it from the fan-out rather than forward a potential private body.
    metadata = data.get("metadata")
    if isinstance(metadata, dict):
        metadata.pop("automod_reason", None)
    elif isinstance(metadata, str):
        data["metadata"] = None

    # Reaction "me" flags describe the serializer's viewer, not the receiver.
    reactions = data.get("reactions")
    if isinstance(reactions, list):
        for reaction in reactions:
            if isinstance(reaction, dict):
                reaction["me"] = False

    return data


def _resolve_recipients(
    servers_mod: Any,
    messaging: Any,
    channel_id: int,
    conversation_id: Optional[int],
    actor_id,
    server_id_hint: Optional[int] = None,
    preresolved_server_id: Optional[int] = None,
    preresolved_channel_id: Optional[int] = None,
    preresolved_non_server: bool = False,
) -> Tuple[list, Optional[int]]:
    """Resolve the user ids a message event must reach.

    For server channels only members that can actually VIEW the channel
    (``channels.view`` permission) receive the event — never the entire
    member list, which would leak message content to members barred from
    private/restricted channels. Falls back to conversation participants
    ONLY for DM/group conversations.

    ``server_id_hint`` lets system actors that are not server members
    (AutoMod, background scans — user id 0 or a bot id that may not be a
    member) still drive the per-member ``channels.view`` filtering: the
    hint only supplies the channel's server scope, every recipient is
    still individually permission-checked below.

    ``preresolved_server_id`` / ``preresolved_channel_id`` /
    ``preresolved_non_server`` carry a verdict the caller already
    resolved in the same request (the REST send route, the edit
    channel-view gate, and the delete channel-view gate resolve the
    channel, its conversation alias, or the genuine-DM negative before
    broadcasting). When supplied, the
    ``get_channel`` +
    ``channel_exists`` probes below are skipped entirely: they would
    only re-derive that verdict. Every recipient is still individually
    permission-checked below, and a conversation-id alias checks the
    BACKING channel id, matching the direct channel-id spelling. With
    no verdict supplied the probes run exactly as before.

    Returns ``(user_ids, server_id)``; ``server_id`` is resolved once per
    broadcast here so callers never need a second channel lookup.
    """
    user_ids: list = []
    server_id = None
    is_server_channel = False

    # Imported-but-uninitialized modules raise on every lookup. Treat them as
    # absent: without a servers store there cannot be a server channel, so a
    # DM must still reach its participants instead of failing closed.
    from src.core.events.gateway_emit import _module_is_live

    if not _module_is_live(servers_mod):
        servers_mod = None
    if not _module_is_live(messaging):
        messaging = None

    # Bound on every path: the preresolved-server branch trusts the caller's
    # scope without a channel lookup, and the chain below reads this only
    # when that branch did not run.
    channel = None
    if servers_mod:
        if preresolved_server_id:
            # The caller resolved this server channel (directly or via its
            # conversation alias) moments ago in the same request; trust
            # that verdict for scoping and check members against the real
            # backing channel id below. No get_channel/channel_exists probe.
            is_server_channel = True
            server_id = int(preresolved_server_id)
            if preresolved_channel_id:
                channel_id = int(preresolved_channel_id)
        elif preresolved_non_server:
            # The caller reverse-resolved this id and found no backing
            # channel (genuine DM/group). Skip both probes; the
            # participant fallback below is the DM/group audience.
            channel = None
        else:
            try:
                channel = servers_mod.get_channel(channel_id, actor_id)
            except Exception:
                channel = None
        if preresolved_server_id or preresolved_non_server:
            pass
        elif channel is not None:
            is_server_channel = True
            server_id = getattr(channel, "server_id", None)
        elif server_id_hint:
            # System-actor path: the actor cannot pass the membership check
            # inside get_channel, so the caller-supplied scope is used purely
            # as the filter domain — recipients are still verified per member.
            is_server_channel = True
            server_id = int(server_id_hint)
        else:
            # FAIL CLOSED on an unresolved channel. ``get_channel`` returns
            # None for several distinct reasons: the id is a DM/group id, the
            # actor is no longer a member, the actor lost ``channels.view``,
            # the channel was deleted, or the lookup itself failed. Treating
            # every None as "DM" and falling through to the raw conversation
            # participant list reintroduces the audience leak this helper
            # exists to prevent — a server channel whose viewer walk failed
            # would be delivered to every participant via the DM fallback.
            # Probe membership-agnostically: if the id names a server channel
            # at all, keep it in the server-channel path (user_ids stays empty
            # when no server_id could be resolved, so no event is broadcast).
            channel_exists = getattr(servers_mod, "channel_exists", None)
            if callable(channel_exists):
                try:
                    if channel_exists(channel_id):
                        is_server_channel = True
                except Exception:
                    # If we cannot even prove the id is NOT a server channel,
                    # fail closed rather than risk a server-wide leak.
                    is_server_channel = True
        if is_server_channel and server_id:
            # The member listing is the expensive part of fanout: a burst of
            # messages to one channel re-runs the same ``srv_members`` query
            # for every send. Memoize it in a bounded, short-TTL cache that is
            # invalidated on every membership write. The ``channels.view``
            # verdict below is resolved from the authoritative permission
            # tables on every broadcast (one batched query), so a
            # permission change takes effect immediately without extra
            # invalidation.
            from src.core.servers.manager.channel_audience_cache import (
                get_cached_channel_members,
            )

            members = get_cached_channel_members(servers_mod, server_id)
            has_permission = getattr(servers_mod, "has_permission", None)
            get_viewers = getattr(servers_mod, "get_channel_view_user_ids", None)

            # One set-based channels.view resolution for the whole roster
            # replaces one has_permission call per member. The bulk
            # resolver uses the same tables/helpers as the per-user path,
            # so the allowed set is identical; iterating ``members`` keeps
            # the original recipient order. Objects without the bulk API
            # (and a failing bulk read) keep the authoritative per-member
            # walk, so no verdict is widened on the fallback path.
            bulk_allowed = None
            if callable(get_viewers):
                try:
                    # ``callable()`` narrows the looked-up attribute to an
                    # untyped callable, so the returned viewers are asserted.
                    bulk_allowed = set(
                        cast(
                            Iterable[Any],
                            get_viewers(list(members), server_id, channel_id),
                        )
                    )
                except Exception as bulk_error:
                    logger.debug(f"bulk channel-view resolution failed: {bulk_error}")

            if bulk_allowed is not None:
                user_ids.extend(
                    member_id for member_id in members if member_id in bulk_allowed
                )
            else:
                for member_id in members:
                    if has_permission is None:
                        # Without a permission API we cannot verify channel
                        # access; exclude rather than over-broadcast.
                        continue
                    try:
                        if has_permission(
                            member_id, server_id, "channels.view", channel_id
                        ):
                            user_ids.append(member_id)
                    except Exception as member_error:
                        logger.debug(f"broadcast member lookup failed: {member_error}")
            # An empty permission-filtered audience is authoritative. Falling
            # back to the raw conversation participants here would reconstruct
            # the server-wide audience for a restricted channel the members
            # cannot view — the exact leak this filter exists to prevent.
            # (Mirrors core.events.gateway_emit.resolve_channel_event_recipients.)

    # The participant fallback is for DMs/groups ONLY. A server channel that
    # resolved to zero viewers must broadcast to nobody, not to the whole
    # conversation — a failed/empty permission walk must fail closed.
    if not user_ids and messaging and not is_server_channel:
        participants_conversation_id = (
            conversation_id if conversation_id is not None else channel_id
        )
        try:
            participants = messaging.get_participants(
                actor_id, participants_conversation_id
            )
            user_ids = [p.user_id for p in (participants or [])]
        except Exception as participant_error:
            logger.debug(f"broadcast participant lookup failed: {participant_error}")

        # Reuse the router's two-way block filter: a blocked party must not
        # receive the actor's message events just because this emitter hands
        # the dispatcher an explicit user_ids list instead of routing by
        # server_id. The helper keeps the audience when no relationship source
        # is wired (matching the router), but a failing filter must fail closed.
        if user_ids:
            try:
                from src.core.events.gateway_emit import (
                    _dm_participants_without_blocks,
                )

                user_ids = _dm_participants_without_blocks(user_ids, actor_id)
            except Exception as filter_error:
                logger.debug(f"DM block filter unavailable: {filter_error}")
                # The block filter is authoritative for an explicit audience.
                # Without it no participant is proven safe, so deliver to
                # nobody rather than widening back to the unfiltered list.
                user_ids = []

    return user_ids, server_id


class BroadcastMixin:
    async def _broadcast_message_create(
        self,
        response,
        server_id: Optional[int],
        cid: int,
        servers_mod: Any,
        messaging: Any,
        current_user,
        conversation_id: Optional[int] = None,
        preresolved_server_id: Optional[int] = None,
        preresolved_channel_id: Optional[int] = None,
        preresolved_non_server: bool = False,
    ) -> None:
        """Broadcast MESSAGE_CREATE event via WebSocket (fire and forget)."""
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import build_message_create

            if ws_is_setup():
                dispatcher = get_dispatcher()

                async def broadcast_task():
                    try:
                        user_ids, resolved_server_id = _resolve_recipients(
                            servers_mod,
                            messaging,
                            cid,
                            conversation_id,
                            current_user.user_id,
                            preresolved_server_id=preresolved_server_id,
                            preresolved_channel_id=preresolved_channel_id,
                            preresolved_non_server=preresolved_non_server,
                        )

                        if user_ids:
                            event = build_message_create(
                                _fanout_safe_message_body(response),
                                channel_id=cid,
                                server_id=resolved_server_id or server_id,
                            )
                            await dispatcher.dispatch_event(event, user_ids)
                    except Exception as e:
                        logger.warning(f"Failed to broadcast MESSAGE_CREATE: {e}")

                _spawn_broadcast(broadcast_task())
        except Exception as task_error:
            logger.debug(f"broadcast task scheduling failed: {task_error}")

    async def _broadcast_message_update(
        self,
        response,
        cid: int,
        servers_mod: Any,
        messaging: Any,
        current_user,
        conversation_id: Optional[int] = None,
        preresolved_server_id: Optional[int] = None,
        preresolved_channel_id: Optional[int] = None,
        preresolved_non_server: bool = False,
    ) -> None:
        """Broadcast MESSAGE_UPDATE event via WebSocket (fire and forget).

        ``conversation_id`` is the edited message's ACTUAL conversation id;
        recipients are always derived from it so an edit broadcast can never
        leak content into a different conversation.

        ``preresolved_*`` carry the edit gate's already-resolved channel
        verdict (see ``_resolve_recipients``); with no verdict supplied the
        resolver's fail-closed probes run exactly as before.
        """
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import build_message_update

            if ws_is_setup():
                dispatcher = get_dispatcher()

                async def dispatch_task():
                    try:
                        user_ids, event_server_id = _resolve_recipients(
                            servers_mod,
                            messaging,
                            cid,
                            conversation_id,
                            current_user.user_id,
                            preresolved_server_id=preresolved_server_id,
                            preresolved_channel_id=preresolved_channel_id,
                            preresolved_non_server=preresolved_non_server,
                        )

                        if user_ids:
                            event = build_message_update(
                                _fanout_safe_message_body(response),
                                channel_id=cid,
                                server_id=event_server_id,
                            )
                            await dispatcher.dispatch_event(event, user_ids)
                    except Exception as e:
                        logger.debug(f"Failed to broadcast MESSAGE_UPDATE: {e}")

                _spawn_broadcast(dispatch_task())
        except Exception as task_error:
            logger.debug(f"dispatch task scheduling failed: {task_error}")

    async def _broadcast_message_delete(
        self,
        mid: int,
        channel_id: int,
        conversation_id: int,
        servers_mod: Any,
        messaging: Any,
        current_user,
        preresolved_server_id: Optional[int] = None,
        preresolved_channel_id: Optional[int] = None,
        preresolved_non_server: bool = False,
    ) -> None:
        """Broadcast MESSAGE_DELETE event via WebSocket (fire and forget).

        ``channel_id`` labels the event with the URL channel the client
        addressed; ``conversation_id`` MUST be the deleted message's actual
        conversation and drives participant resolution.

        ``preresolved_*`` carry a gate verdict the caller already resolved
        in the same request (see ``_resolve_recipients``); with no verdict
        supplied the resolver's fail-closed probes run exactly as before.
        """
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import build_message_delete

            if ws_is_setup():
                dispatcher = get_dispatcher()

                async def dispatch_task():
                    try:
                        user_ids, server_id = _resolve_recipients(
                            servers_mod,
                            messaging,
                            int(channel_id),
                            int(conversation_id),
                            current_user.user_id,
                            preresolved_server_id=preresolved_server_id,
                            preresolved_channel_id=preresolved_channel_id,
                            preresolved_non_server=preresolved_non_server,
                        )

                        if user_ids:
                            event = build_message_delete(
                                mid,
                                channel_id,
                                server_id=server_id,
                                actor_id=getattr(current_user, "user_id", None),
                            )
                            await dispatcher.dispatch_event(event, user_ids)
                    except Exception as e:
                        logger.debug(f"Failed to broadcast MESSAGE_DELETE: {e}")

                _spawn_broadcast(dispatch_task())
        except Exception as task_error:
            logger.debug(f"dispatch task scheduling failed: {task_error}")

    async def _broadcast_message_delete_pair(
        self,
        tombstone_response,
        mid: int,
        channel_id: int,
        conversation_id: int,
        servers_mod: Any,
        messaging: Any,
        current_user,
        preresolved_server_id: Optional[int] = None,
        preresolved_channel_id: Optional[int] = None,
        preresolved_non_server: bool = False,
    ) -> None:
        """Broadcast a delete's tombstone MESSAGE_UPDATE + MESSAGE_DELETE once.

        A single delete previously scheduled ``_broadcast_message_update``
        and ``_broadcast_message_delete`` as two background tasks, and each
        task ran ``_resolve_recipients`` with identical arguments -- so one
        delete paid the recipient resolution twice (the cached member list,
        the bulk ``channels.view`` verdict over the whole roster, or the
        DM participant/block walk). This pair helper resolves the audience
        exactly once and dispatches both events to it, in the same order
        (UPDATE tombstone first, then DELETE). ``tombstone_response=None``
        (tombstone construction failed in the route) dispatches only the
        DELETE, exactly as the route's separate fallback did. The
        standalone helpers above are unchanged for other callers.
        """
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import build_message_delete, build_message_update

            if ws_is_setup():
                dispatcher = get_dispatcher()

                async def dispatch_task():
                    try:
                        user_ids, server_id = _resolve_recipients(
                            servers_mod,
                            messaging,
                            int(channel_id),
                            int(conversation_id),
                            current_user.user_id,
                            preresolved_server_id=preresolved_server_id,
                            preresolved_channel_id=preresolved_channel_id,
                            preresolved_non_server=preresolved_non_server,
                        )
                    except Exception as e:
                        logger.debug(
                            f"Failed to resolve recipients for delete pair: {e}"
                        )
                        return

                    if not user_ids:
                        return

                    if tombstone_response is not None:
                        try:
                            update_event = build_message_update(
                                _fanout_safe_message_body(tombstone_response),
                                channel_id=channel_id,
                                server_id=server_id,
                            )
                            await dispatcher.dispatch_event(update_event, user_ids)
                        except Exception as e:
                            logger.debug(f"Failed to broadcast MESSAGE_UPDATE: {e}")

                    try:
                        delete_event = build_message_delete(
                            mid,
                            channel_id,
                            server_id=server_id,
                            actor_id=getattr(current_user, "user_id", None),
                        )
                        await dispatcher.dispatch_event(delete_event, user_ids)
                    except Exception as e:
                        logger.debug(f"Failed to broadcast MESSAGE_DELETE: {e}")

                _spawn_broadcast(dispatch_task())
        except Exception as task_error:
            logger.debug(f"dispatch task scheduling failed: {task_error}")
