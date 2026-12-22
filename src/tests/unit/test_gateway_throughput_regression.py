"""Gateway throughput / back-pressure regression tests.

These tie the coalescing queue, render cache, subscription index and bounded
push fan-out together under burst load. The assertions are structural (frame
counts, batch counts, shed counts) rather than wall-clock timings, so they do
not flake on a busy CI worker.
"""

import asyncio
import threading
from typing import cast
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.artifacts import ArtifactSubscriptionRegistry
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.intents import ALL_INTENTS
from src.api.websocket.session import SessionManager
from src.core.events.models import Event
from src.core.events.types import EventType


class _SessionManager:
    def __init__(self, connections):
        self._connections = connections

    def get_connections_for_users(self, user_ids):
        return list(self._connections)

    def record_event(self, session_id, event):
        pass


class CountingConnection(Connection):
    """Connection that counts coalesced writer invocations."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.write_calls = 0

    async def _write_frames(self, frames):
        self.write_calls += 1
        return await super()._write_frames(frames)


async def _pause_auto_flush(conn):
    """Stop the timer task so the test controls exactly when flushes happen."""
    task = conn._batcher_task
    conn._batcher_task = None
    if task is not None:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def _connection(name, *, queue_size=4096, max_batch=64):
    conn = CountingConnection(
        websocket=AsyncMock(), connection_id=name, intents=ALL_INTENTS
    )
    conn.state = ConnectionState.READY
    conn.user_id = 123
    conn.is_selftest = True
    conn.enable_batching(queue_size=queue_size, max_batch=max_batch, flush_interval=1.0)
    return conn


@pytest.mark.asyncio
async def test_burst_fanout_coalesces_writes_without_losing_frames(monkeypatch):
    import src.api.websocket.dispatcher as dispatcher_module

    real_renderer = dispatcher_module.stringify_snowflake_ids
    render_calls = []

    def counting_renderer(data):
        render_calls.append(data)
        return real_renderer(data)

    monkeypatch.setattr(dispatcher_module, "stringify_snowflake_ids", counting_renderer)

    connections = [_connection(f"c{i}") for i in range(200)]
    for conn in connections:
        await _pause_auto_flush(conn)
    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))

    try:
        for seq in range(20):
            event = Event(
                event_type=EventType.MESSAGE_CREATE,
                data={"message_id": 1000 + seq, "content": "burst"},
            )
            await dispatcher.dispatch_event(event, [123])

        for conn in connections:
            await conn.flush_outbound()
    finally:
        for conn in connections:
            await conn.stop_batching()

    # 200 connections x 20 events = 4000 independent WebSocket frames.
    for conn in connections:
        frames = [
            call.args[0]
            for call in cast(AsyncMock, conn.websocket.send_json).await_args_list
        ]
        assert len(frames) == 20
        assert [frame["s"] for frame in frames] == list(range(1, 21))
        assert conn.write_calls == 1  # 20 frames coalesced into one flush

    assert sum(conn.write_calls for conn in connections) == 200
    # Distinct event payloads are rendered once each, not once per recipient.
    assert len(render_calls) == 20
    assert dispatcher.get_render_cache_stats()["misses"] == 20


@pytest.mark.asyncio
async def test_fanout_resolves_live_gate_authorities_once_not_per_recipient(
    monkeypatch,
):
    """One fan-out resolves gate authorities O(1) times, not once per socket.

    ``_live_dispatch_authorized`` used to re-run ``import src.api`` +
    ``get_servers()`` / ``get_messaging()`` / ``get_relationships()`` (and the
    bound-method lookups) for EVERY recipient. The fan-out now resolves that
    invariant bundle once and hands it to the gate; the viewer-specific
    verdict calls (``get_channel`` here, the pairwise block query) must still
    run per recipient so the live re-check is not weakened.
    """
    import src.api as api

    counts = {"servers": 0, "messaging": 0, "relationships": 0}
    checker_calls = []
    get_channel_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            return True

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            return object()

    class _Messaging:
        def is_participant(self, channel_id, user_id):
            return True

    class _Relationships:
        # Deliberately no ``get_all_blocked_ids_bulk``: the fan-out falls back
        # to the pairwise checker, which the bundle must resolve once.
        def is_blocked_by_either(self, recipient_id, actor_id):
            checker_calls.append((recipient_id, actor_id))
            return False

    def _counted(name, value):
        def _getter():
            counts[name] += 1
            return value

        return _getter

    monkeypatch.setattr(api, "get_servers", _counted("servers", _Servers()))
    monkeypatch.setattr(api, "get_messaging", _counted("messaging", _Messaging()))
    monkeypatch.setattr(
        api, "get_relationships", _counted("relationships", _Relationships())
    )

    connections = []
    for i in range(6):
        conn = Connection(
            websocket=AsyncMock(), connection_id=f"authz-{i}", intents=ALL_INTENTS
        )
        conn.state = ConnectionState.READY
        conn.user_id = 1000 + i
        conn.is_selftest = True
        connections.append(conn)

    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"author_id": 555, "channel_id": 99, "content": "hi"},
        server_id=700,
        channel_id=99,
    )

    sent = await dispatcher.dispatch_event(event, [1000, 1001, 1002, 1003, 1004, 1005])

    assert sent == 6
    # Authority resolution is fan-out-level work: the existence verdict and
    # the gate bundle each resolve once; the bulk-block probe resolves the
    # relationships authority once more. None of them scale with recipients.
    assert counts["servers"] <= 2
    assert counts["messaging"] <= 1
    assert counts["relationships"] <= 2
    # The per-viewer verdicts still run for every socket (authz intact).
    assert get_channel_calls == [(99, uid) for uid in range(1000, 1006)]
    assert checker_calls == [(uid, 555) for uid in range(1000, 1006)]


@pytest.mark.asyncio
async def test_invite_fanout_resolves_invite_authority_once_not_per_recipient(
    monkeypatch,
):
    """An INVITE_CREATE fan-out resolves the permission authority O(1) times.

    The bundle hoist covered ``get_server`` but ``_live_invite_authorized``
    still re-ran ``import src.api`` + ``get_servers()`` + the
    ``has_permission`` attribute lookup for EVERY recipient of an invite
    frame. The fan-out now resolves ``has_permission`` into the bundle once;
    the per-viewer ``has_permission`` verdicts (and the ``get_server``
    membership verdict) must still run per socket, and a verified denial
    (neither ``invites.manage`` nor ``invites.create``) still withholds
    that recipient's frame.
    """
    import src.api as api

    counts = {"servers": 0, "messaging": 0, "relationships": 0}
    permission_calls = []

    class _Servers:
        def get_server(self, server_id, user_id):
            return True

        def has_permission(self, user_id, server_id, permission, *args):
            permission_calls.append((user_id, permission, args))
            # 1002 lost both grants after the audience snapshot.
            return permission == "invites.create" and user_id != 1002

    class _Messaging:
        def is_participant(self, channel_id, user_id):
            return True

    class _Relationships:
        def is_blocked_by_either(self, recipient_id, actor_id):
            return False

    def _counted(name, value):
        def _getter():
            counts[name] += 1
            return value

        return _getter

    monkeypatch.setattr(api, "get_servers", _counted("servers", _Servers()))
    monkeypatch.setattr(api, "get_messaging", _counted("messaging", _Messaging()))
    monkeypatch.setattr(
        api, "get_relationships", _counted("relationships", _Relationships())
    )

    connections = []
    for i in range(6):
        conn = Connection(
            websocket=AsyncMock(), connection_id=f"invite-{i}", intents=ALL_INTENTS
        )
        conn.state = ConnectionState.READY
        conn.user_id = 1000 + i
        conn.is_selftest = True
        connections.append(conn)

    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    event = Event(
        event_type=EventType.INVITE_CREATE,
        data={
            "author_id": 555,
            "invite": {"channel_id": 99, "code": "secret-code"},
        },
        server_id=700,
    )

    sent = await dispatcher.dispatch_event(event, [1000, 1001, 1002, 1003, 1004, 1005])

    # 1002's verified denial withholds only their frame.
    assert sent == 5
    # Authority resolution is fan-out-level work (bundle once; the bulk-block
    # probe resolves relationships once more). It must not scale to 6.
    assert counts["servers"] <= 2
    assert counts["messaging"] <= 1
    assert counts["relationships"] <= 2
    # Per-viewer verdicts still run for every socket: manage first, then the
    # channel-scoped create check (skipped verdict only on manage success,
    # which never happens here).
    expected = []
    for uid in range(1000, 1006):
        expected.append((uid, "invites.manage", ()))
        expected.append((uid, "invites.create", (99,)))
    assert permission_calls == expected


@pytest.mark.asyncio
async def test_fanout_pre_gate_probes_reuse_bundle_authorities_once(
    monkeypatch,
):
    """Pre-gate probes share the one bundle resolution, not their own.

    ``dispatch_event`` resolved the channel-existence verdict
    (``get_servers``) and the bulk block map (``get_relationships``)
    BEFORE building the authz bundle, which resolved both authorities
    again -- so every server-channel fan-out paid two ``get_servers``
    and two ``get_relationships`` resolutions (plus the attribute
    lookups) although only one of each is fan-out-invariant. The bundle
    is now resolved first and the probes consume its authorities; the
    per-viewer ``get_channel`` verdicts must still run per socket and a
    verified bulk block must still withhold that recipient.
    """
    import src.api as api

    counts = {"servers": 0, "messaging": 0, "relationships": 0}
    bulk_calls = []
    exists_calls = []
    get_channel_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            exists_calls.append(channel_id)
            return True

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            return object()

    class _Messaging:
        def is_participant(self, channel_id, user_id):
            return True

    class _Relationships:
        def get_all_blocked_ids_bulk(self, user_ids):
            bulk_calls.append(list(user_ids))
            # 1002 blocked the actor (and vice versa) after the snapshot.
            return {uid: ([555] if uid == 1002 else []) for uid in user_ids}

        def is_blocked_by_either(self, recipient_id, actor_id):
            raise AssertionError("bulk verdict must decide the block arm")

    def _counted(name, value):
        def _getter():
            counts[name] += 1
            return value

        return _getter

    monkeypatch.setattr(api, "get_servers", _counted("servers", _Servers()))
    monkeypatch.setattr(api, "get_messaging", _counted("messaging", _Messaging()))
    monkeypatch.setattr(
        api, "get_relationships", _counted("relationships", _Relationships())
    )

    connections = []
    for i in range(6):
        conn = Connection(
            websocket=AsyncMock(), connection_id=f"pregate-{i}", intents=ALL_INTENTS
        )
        conn.state = ConnectionState.READY
        conn.user_id = 1000 + i
        conn.is_selftest = True
        connections.append(conn)

    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"author_id": 555, "channel_id": 99, "content": "hi"},
        server_id=700,
        channel_id=99,
    )

    sent = await dispatcher.dispatch_event(event, [1000, 1001, 1002, 1003, 1004, 1005])

    # 1002's verified bulk block withholds only their frame.
    assert sent == 5
    # Each authority resolves exactly once per fan-out: the bundle feeds
    # the gate, the existence verdict and the bulk block map alike.
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    assert bulk_calls == [[555, 1000, 1001, 1002, 1003, 1004, 1005]]
    assert exists_calls == [99]
    # Per-viewer verdicts still run for every non-blocked socket.
    assert get_channel_calls == [(99, uid) for uid in range(1000, 1006) if uid != 1002]


@pytest.mark.asyncio
async def test_slow_consumer_queue_is_bounded_and_counts_shedding():
    conn = _connection("slow", queue_size=8, max_batch=4)
    await _pause_auto_flush(conn)
    batcher = conn.outbound_batcher
    assert batcher is not None
    try:
        pending_samples = []
        accepted = 0
        for i in range(100):
            if await conn.send_json({"op": 1, "s": i}):
                accepted += 1
            pending_samples.append(batcher.pending)

        assert accepted == 8
        assert max(pending_samples) == 8
        assert batcher.stats()["dropped_frames"] == 92

        await conn.flush_outbound()
        sent = [
            call.args[0]["s"]
            for call in cast(AsyncMock, conn.websocket.send_json).await_args_list
        ]
        assert sent == list(range(8))  # oldest accepted frames, in order
    finally:
        await conn.stop_batching()


@pytest.mark.asyncio
async def test_one_saturated_connection_does_not_block_other_recipients():
    saturated = _connection("saturated", queue_size=1, max_batch=1)
    healthy = _connection("healthy")
    await _pause_auto_flush(saturated)
    await _pause_auto_flush(healthy)
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager([saturated, healthy]))
    )

    try:
        # Saturate one connection before the fan-out.
        assert await saturated.send_json({"op": 99}) is True
        event = Event(
            event_type=EventType.PRESENCE_UPDATE,
            data={"user_id": 5, "status": "online"},
        )
        sent = await dispatcher.dispatch_event(event, [123])

        await saturated.flush_outbound()
        await healthy.flush_outbound()
    finally:
        await saturated.stop_batching()
        await healthy.stop_batching()

    # The saturated connection sheds the frame (backpressure reported as a
    # non-success); the healthy one still receives it.
    assert sent == 1
    assert saturated.outbound_batcher is None
    healthy_frames = [
        call.args[0]
        for call in cast(AsyncMock, healthy.websocket.send_json).await_args_list
    ]
    assert len(healthy_frames) == 1
    assert healthy_frames[0]["d"]["user_id"] == "5"


@pytest.mark.asyncio
async def test_identical_presence_burst_renders_once(monkeypatch):
    import src.api.websocket.dispatcher as dispatcher_module

    real_renderer = dispatcher_module.stringify_snowflake_ids
    render_calls = []

    def counting_renderer(data):
        render_calls.append(data)
        return real_renderer(data)

    monkeypatch.setattr(dispatcher_module, "stringify_snowflake_ids", counting_renderer)

    conn = _connection("presence")
    # Batching is irrelevant to rendering; disable it so every frame is on the
    # wire immediately and the count is deterministic.
    await conn.stop_batching()
    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager([conn])))

    for _ in range(500):
        await dispatcher.dispatch_event(
            Event(
                event_type=EventType.PRESENCE_UPDATE,
                data={"user_id": 77, "status": "idle", "custom_status": "afk"},
            ),
            [123],
        )

    assert len(render_calls) == 1
    assert len(cast(AsyncMock, conn.websocket.send_json).await_args_list) == 500


@pytest.mark.asyncio
async def test_duplicate_user_ids_do_not_duplicate_fanout():
    """A repeated user id must not deliver the same frame to one socket twice.

    Direct dispatcher callers bypass ``EventRouter``'s recipient dedupe, so
    ``[123, 123, 123]`` reaches the connection lookup verbatim. Before the
    lookup deduped, that produced three frames, three sequence numbers and
    three serialization/send passes on a single connection.
    """
    from src.api.websocket.session import SessionManager

    # Build without __init__ so the test never touches Valkey.
    session_manager = object.__new__(SessionManager)
    session_manager._connections = {}
    session_manager._user_connections = {}
    session_manager._lock = threading.Lock()

    conn = Connection(websocket=AsyncMock(), connection_id="dup", intents=ALL_INTENTS)
    conn.state = ConnectionState.READY
    conn.user_id = 123
    conn.is_selftest = True
    session_manager._connections[conn.connection_id] = conn
    session_manager._user_connections[123] = {conn.connection_id}

    # Dedupe at the lookup boundary, preserving first-seen order.
    assert session_manager.get_connections_for_users([123, 123, 123]) == [conn]

    dispatcher = GatewayDispatcher(cast(SessionManager, session_manager))
    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"message_id": 1, "content": "once"},
    )
    sent = await dispatcher.dispatch_event(event, [123, 123, 123])

    assert sent == 1
    assert conn.sequence == 1
    frames = [
        call.args[0]
        for call in cast(AsyncMock, conn.websocket.send_json).await_args_list
    ]
    assert len(frames) == 1
    assert frames[0]["s"] == 1


@pytest.mark.asyncio
async def test_subscription_teardown_stays_indexed_at_scale():
    registry = ArtifactSubscriptionRegistry()
    # A large registry with many users/tabs must not slow a single teardown.
    for i in range(5000):
        registry.subscribe(1000 + i, 10_000 + i, f"tab-{i}")
    registry.subscribe(42, 7, "victim-a")
    registry.subscribe(42, 7, "victim-b")

    class CountingDict(dict):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.items_calls = 0

        def items(self):
            self.items_calls += 1
            return super().items()

    registry._connection_subs = CountingDict(registry._connection_subs)
    registry.unsubscribe(42, 7, "victim-a")
    assert registry.get_subscribers(7) == {42}
    registry.unsubscribe_connection("victim-b", 42)
    assert registry.get_subscribers(7) == set()
    assert registry._connection_subs.items_calls == 0


@pytest.mark.asyncio
async def test_flush_task_wakes_early_on_burst():
    """The interval bounds latency but a burst should not wait for the timer."""
    conn = CountingConnection(
        websocket=AsyncMock(), connection_id="wake", intents=ALL_INTENTS
    )
    conn.state = ConnectionState.READY
    conn.is_selftest = True
    # A long interval: early wakeup is the only way these frames get flushed.
    conn.enable_batching(queue_size=64, max_batch=64, flush_interval=5.0)
    try:
        for i in range(10):
            await conn.send_json({"op": 1, "s": i})
        # Short wait only: the timer is 5 seconds.
        for _ in range(50):
            if conn.write_calls:
                break
            await asyncio.sleep(0.002)
    finally:
        await conn.stop_batching()

    assert conn.write_calls >= 1
    assert len(cast(AsyncMock, conn.websocket.send_json).await_args_list) == 10


@pytest.mark.asyncio
async def test_raw_fanout_pre_gate_probes_reuse_bundle_authorities_once(
    monkeypatch,
):
    """Raw fan-out pre-gate probes share the bundle, like dispatch_event.

    ``dispatch_raw_to_users`` (the VOICE_SPEAKING hot path) resolved the
    gate bundle once but never resolved the bulk block map or the
    channel-existence verdict, so every recipient still paid the gate's
    fallback: one uncached pairwise ``is_blocked_by_either`` query per
    socket (plus a per-recipient memoized-probe lookup). Both probes now
    resolve once from the bundle authorities -- one bulk read and one
    existence probe per fan-out -- while per-viewer ``get_channel``
    verdicts still run per socket and a verified bulk block withholds
    only its recipient.
    """
    import src.api as api

    from src.api.websocket.dispatcher import (
        clear_live_dispatch_channel_exists_cache,
    )
    from src.api.websocket.opcodes import GatewayOpcode

    clear_live_dispatch_channel_exists_cache()
    counts = {"servers": 0, "messaging": 0, "relationships": 0}
    bulk_calls = []
    exists_calls = []
    get_channel_calls = []
    checker_calls = []

    class _Servers:
        def channel_exists(self, channel_id):
            exists_calls.append(channel_id)
            return True

        def get_channel(self, channel_id, user_id):
            get_channel_calls.append((channel_id, user_id))
            return object()

    class _Messaging:
        def is_participant(self, channel_id, user_id):
            return True

    class _Relationships:
        def get_all_blocked_ids_bulk(self, user_ids):
            bulk_calls.append(list(user_ids))
            # 1002 blocked the actor (and vice versa) after the snapshot.
            return {uid: ([555] if uid == 1002 else []) for uid in user_ids}

        def is_blocked_by_either(self, recipient_id, actor_id):
            checker_calls.append((recipient_id, actor_id))
            return False

    def _counted(name, value):
        def _getter():
            counts[name] += 1
            return value

        return _getter

    monkeypatch.setattr(api, "get_servers", _counted("servers", _Servers()))
    monkeypatch.setattr(api, "get_messaging", _counted("messaging", _Messaging()))
    monkeypatch.setattr(
        api, "get_relationships", _counted("relationships", _Relationships())
    )

    connections = []
    for i in range(6):
        conn = Connection(
            websocket=AsyncMock(), connection_id=f"raw-pregate-{i}", intents=ALL_INTENTS
        )
        conn.state = ConnectionState.READY
        conn.user_id = 1000 + i
        conn.is_selftest = True
        connections.append(conn)

    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    sent = await dispatcher.dispatch_raw_to_users(
        [1000, 1001, 1002, 1003, 1004, 1005],
        GatewayOpcode.VOICE_SPEAKING,
        {"user_id": 555, "server_id": 700, "channel_id": 99, "speaking": True},
    )

    # 1002's verified bulk block withholds only their frame.
    assert sent == 5
    # Each authority resolves exactly once per fan-out: the bundle feeds
    # both the gate and the pre-gate probes.
    assert counts == {"servers": 1, "messaging": 1, "relationships": 1}
    # One bulk read replaces the per-socket pairwise queries entirely.
    assert bulk_calls == [[555, 1000, 1001, 1002, 1003, 1004, 1005]]
    assert checker_calls == []
    assert exists_calls == [99]
    # Per-viewer verdicts still run for every non-blocked socket.
    assert get_channel_calls == [(99, uid) for uid in range(1000, 1006) if uid != 1002]


# ---------------------------------------------------------------------------
# Batched fan-out enqueue without a task per recipient
# ---------------------------------------------------------------------------


def _inline_connection(name, *, batched=True, queue_size=4096):
    conn = Connection(websocket=AsyncMock(), connection_id=name, intents=ALL_INTENTS)
    conn.state = ConnectionState.READY
    conn.user_id = 123
    conn.is_selftest = True
    if batched:
        conn.enable_batching(queue_size=queue_size, max_batch=64, flush_interval=1.0)
    return conn


def _inline_event(seq):
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"message_id": 1000 + seq, "content": "burst"},
    )


def _spy_gather(monkeypatch):
    """Record the size of every asyncio.gather the dispatcher issues."""
    sizes = []
    real_gather = asyncio.gather

    def spy_gather(*aws, **kwargs):
        sizes.append(len(aws))
        return real_gather(*aws, **kwargs)

    monkeypatch.setattr(asyncio, "gather", spy_gather)
    return sizes


@pytest.mark.asyncio
async def test_batched_fanout_creates_no_recipient_tasks(monkeypatch):
    """300 batched sockets x 20 events fan out with no gather task each.

    A batched send only scrubs and enqueues its frame (no await), so
    gathering it wrapped every recipient in an asyncio.Task -- context copy,
    scheduling and a done callback -- that could never suspend.
    """
    connections = [_inline_connection(f"c{i}") for i in range(300)]
    for conn in connections:
        await _pause_auto_flush(conn)

    gather_sizes = _spy_gather(monkeypatch)
    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    try:
        for seq in range(20):
            assert await dispatcher.dispatch_event(_inline_event(seq), [123]) == 300
        for conn in connections:
            await conn.flush_outbound()
    finally:
        for conn in connections:
            await conn.stop_batching()

    # Every recipient was enqueued inline: no recipient task was ever created.
    assert gather_sizes == []
    for conn in connections:
        frames = [
            call.args[0]
            for call in cast(AsyncMock, conn.websocket.send_json).await_args_list
        ]
        # One independent message per frame, in dispatch order.
        assert [frame["s"] for frame in frames] == list(range(1, 21))


@pytest.mark.asyncio
async def test_unbatched_connection_is_still_gathered(monkeypatch):
    """A connection without a batcher keeps the concurrent gather path."""
    batched = _inline_connection("batched")
    plain = _inline_connection("plain", batched=False)
    await _pause_auto_flush(batched)

    gather_sizes = _spy_gather(monkeypatch)
    dispatcher = GatewayDispatcher(
        cast(SessionManager, _SessionManager([batched, plain]))
    )
    try:
        assert await dispatcher.dispatch_event(_inline_event(0), [123]) == 2
        await batched.flush_outbound()
    finally:
        await batched.stop_batching()

    assert gather_sizes == [1]  # only the unbatched send needed a task
    assert batched.websocket.send_json.await_count == 1
    assert plain.websocket.send_json.await_count == 1


@pytest.mark.asyncio
async def test_shed_batched_frame_is_not_counted_as_sent():
    """A full batcher queue still sheds the frame and reports it unsent."""
    conn = _inline_connection("shed", queue_size=1)
    await _pause_auto_flush(conn)
    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager([conn])))
    try:
        assert await dispatcher.dispatch_event(_inline_event(0), [123]) == 1
        # Queue is full: the inline enqueue sheds, exactly as await send_json
        # would have, so the fan-out must not count it as delivered.
        assert await dispatcher.dispatch_event(_inline_event(1), [123]) == 0
        assert conn.outbound_batcher.stats()["dropped_frames"] == 1
    finally:
        await conn.stop_batching()
