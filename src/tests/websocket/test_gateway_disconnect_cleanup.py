"""Regression: an identified socket's disconnect must run voice/offline cleanup.

``gateway_endpoint`` used to evaluate ``connection.is_authenticated`` AFTER
``connection.set_disconnected()`` in its teardown. ``is_authenticated``
requires ``state == READY``, so the condition was always false and the voice
cleanup plus the offline presence transition never ran for ANY disconnect.

The identity check must not depend on the transient connection state either:
``_close_connection`` (heartbeat timeout, pre-auth deadline, protocol error)
already moves the socket to ``DISCONNECTING`` before the message loop returns,
so a fix that merely captures ``is_authenticated`` earlier would still skip
cleanup on every server-initiated close. The identified user id is the durable
fact; these tests pin both paths.

Assertions are scalar/attribute based.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.websocket import gateway as gateway_mod
from src.api.websocket import handshake as handshake_mod
from src.api.websocket.connection import ConnectionState


class _FakeWebSocket:
    def __init__(self) -> None:
        self.accepted = False
        self.closed = None
        self.headers = {}
        self.query_params = {}
        self.client = SimpleNamespace(host="127.0.0.1")

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000, reason=""):
        self.closed = (code, reason)


class _FakeSessionManager:
    heartbeat_interval_ms = 45000

    def __init__(self, remaining: int = 0) -> None:
        self.added = []
        self.removed = []
        self.remaining = remaining

    def generate_connection_id(self) -> str:
        return "conn-disconnect"

    def add_connection(self, connection) -> None:
        self.added.append(connection)

    def remove_connection(self, connection_id):
        self.removed.append(connection_id)
        return None

    def get_user_connection_count(self, user_id: int) -> int:
        return self.remaining


class _FakeDispatcher:
    def __init__(self) -> None:
        self.loops = []

    def set_event_loop(self, loop) -> None:
        self.loops.append(loop)

    async def send_hello(self, connection) -> None:
        return None


async def _run_endpoint(monkeypatch, message_loop, *, remaining: int = 0):
    ws = _FakeWebSocket()
    sessions = _FakeSessionManager(remaining=remaining)
    dispatcher = _FakeDispatcher()
    voice_cleanups = []
    offline_dispatches = []

    async def _fake_voice_cleanup(user_id):
        voice_cleanups.append(user_id)

    async def _fake_offline(
        user_id, presence_module, dispatcher_arg, session_manager=None
    ):
        offline_dispatches.append((user_id, session_manager))

    monkeypatch.setattr(api, "is_self_test_request", lambda request: False)
    monkeypatch.setattr(
        handshake_mod,
        "validate_handshake",
        lambda websocket, is_selftest=False: None,
    )
    monkeypatch.setattr(
        gateway_mod,
        "_get_modules",
        lambda: (sessions, dispatcher, None, None, None),
    )
    monkeypatch.setattr(gateway_mod, "OpcodeHandler", lambda **kwargs: object())
    monkeypatch.setattr(gateway_mod, "_message_loop", message_loop)
    monkeypatch.setattr(gateway_mod, "_ensure_voice_sweeper_task", lambda: None)
    monkeypatch.setattr(gateway_mod, "_cleanup_voice_connection", _fake_voice_cleanup)
    monkeypatch.setattr(gateway_mod, "_dispatch_offline_presence", _fake_offline)

    await gateway_mod.gateway_endpoint(ws)

    assert ws.accepted is True
    assert sessions.removed == ["conn-disconnect"]
    return voice_cleanups, offline_dispatches


@pytest.mark.asyncio
async def test_identified_disconnect_dispatches_offline_and_voice_cleanup(monkeypatch):
    async def _message_loop(connection, handler, dispatcher):
        connection.set_identified(7, "sess", 0)

    voice, offline = await _run_endpoint(monkeypatch, _message_loop)

    assert voice == [7]
    assert [user_id for user_id, _ in offline] == [7]
    # The offline transition must observe the connection AFTER unregistration.
    assert offline[0][1] is not None


@pytest.mark.asyncio
async def test_server_initiated_close_still_cleans_up(monkeypatch):
    """A close that already set DISCONNECTING must not skip the cleanup."""

    async def _message_loop(connection, handler, dispatcher):
        connection.set_identified(9, "sess", 0)
        # ``_close_connection`` does this before returning to the endpoint.
        connection.set_disconnecting()
        assert connection.state == ConnectionState.DISCONNECTING

    voice, offline = await _run_endpoint(monkeypatch, _message_loop)

    assert voice == [9]
    assert [user_id for user_id, _ in offline] == [9]


@pytest.mark.asyncio
async def test_disconnect_with_other_live_sockets_keeps_voice(monkeypatch):
    """A superseded/other-tab socket dropping must not tear down voice.

    Voice signaling is keyed per user, not per socket. When this socket is
    unregistered but the (global) remaining count is still positive -- a
    second tab here, or the RESUME target on a sibling worker -- the voice
    cleanup must be skipped; the last socket out still runs it. The offline
    path is still invoked (it applies its own remaining-count guard).
    """

    async def _message_loop(connection, handler, dispatcher):
        connection.set_identified(11, "sess", 0)

    voice, offline = await _run_endpoint(monkeypatch, _message_loop, remaining=1)

    assert voice == []
    assert [user_id for user_id, _ in offline] == [11]


def _install_fake_voice(
    monkeypatch, *, state, on_disconnect=None, disconnect_error=None
):
    """Patch the voice manager/signaling seams _cleanup_voice_connection uses."""
    import src.core.voice as voice_module

    holder = {"state": state, "signaling": [], "leaves": []}

    def _get_voice_state(user_id):
        return holder["state"]

    def _leave_channel(user_id):
        holder["leaves"].append(user_id)
        holder["state"] = None
        return True

    async def _disconnect_voice_async(user_id):
        holder["signaling"].append(user_id)
        if on_disconnect is not None:
            on_disconnect(holder)
        if disconnect_error is not None:
            raise disconnect_error
        return True

    monkeypatch.setattr(voice_module, "get_voice_state", _get_voice_state)
    monkeypatch.setattr(voice_module, "leave_channel", _leave_channel)
    monkeypatch.setattr(
        voice_module.signaling, "disconnect_voice_async", _disconnect_voice_async
    )
    return holder


@pytest.mark.asyncio
async def test_last_socket_cleanup_leaves_db_voice_state(monkeypatch):
    """Signaling teardown must also drop the voice_states row.

    Socket-close teardown previously called only
    ``disconnect_voice_async``. The row ``join_channel`` wrote survived:
    the user stayed listed in the channel and a same-channel rejoin
    after RESUME failed with UserAlreadyInChannelError.
    """
    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(channel_id=55, joined_at=111),
    )

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["signaling"] == [7]
    assert holder["leaves"] == [7]
    assert holder["state"] is None


@pytest.mark.asyncio
async def test_cleanup_skips_leave_when_rejoin_raced_teardown(monkeypatch):
    """A membership created during the SFU leave must not be deleted.

    The snapshot (channel + joined_at) taken before signaling teardown
    no longer matches the live row, so the cleanup leaves it alone.
    """

    def _rejoin(holder):
        holder["state"] = SimpleNamespace(channel_id=99, joined_at=222)

    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(channel_id=55, joined_at=111),
        on_disconnect=_rejoin,
    )

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["signaling"] == [7]
    assert holder["leaves"] == []
    assert holder["state"].channel_id == 99


@pytest.mark.asyncio
async def test_cleanup_without_db_voice_state_never_leaves(monkeypatch):
    """No voice_states row -> signaling still cleans up, nothing to leave."""
    holder = _install_fake_voice(monkeypatch, state=None)

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["signaling"] == [7]
    assert holder["leaves"] == []


@pytest.mark.asyncio
async def test_signaling_failure_still_leaves_db_voice_state(monkeypatch):
    """A signaling failure must not strand the DB membership row either."""
    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(channel_id=55, joined_at=111),
        disconnect_error=RuntimeError("sfu down"),
    )

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["signaling"] == [7]
    assert holder["leaves"] == [7]


def _install_leave_dispatch_recorder(monkeypatch):
    """Record voice-leave fan-outs _cleanup_voice_connection triggers."""
    from src.api.websocket.handlers.voice import VoiceHandler

    dispatched = []

    async def _record_dispatch(self, **kwargs):
        dispatched.append(kwargs)

    monkeypatch.setattr(VoiceHandler, "_dispatch_voice_state_update", _record_dispatch)
    monkeypatch.setattr(
        gateway_mod, "_get_modules", lambda: (None, None, None, None, object())
    )
    return dispatched


@pytest.mark.asyncio
async def test_last_socket_cleanup_dispatches_voice_leave(monkeypatch):
    """Beyond the DB leave, peers must be told the user left.

    The abrupt-disconnect path removed the row/signal state but never
    fanned out the leave frame, so remaining members kept showing the
    departed user in the channel roster.
    """
    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(
            channel_id=55, joined_at=111, self_mute=True, self_deaf=False
        ),
    )
    dispatched = _install_leave_dispatch_recorder(monkeypatch)

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["leaves"] == [7]
    assert len(dispatched) == 1
    assert dispatched[0]["user_id"] == 7
    assert dispatched[0]["channel_id_for_recipients"] == 55
    # Null event channel is the wire convention for "left the channel".
    assert dispatched[0]["event_channel_id"] is None
    assert dispatched[0]["voice_state"].self_mute is True


@pytest.mark.asyncio
async def test_cleanup_skips_leave_dispatch_when_rejoin_raced(monkeypatch):
    """A raced rejoin kept its membership; no leave frame may claim it left."""

    def _rejoin(holder):
        holder["state"] = SimpleNamespace(channel_id=99, joined_at=222)

    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(channel_id=55, joined_at=111),
        on_disconnect=_rejoin,
    )
    dispatched = _install_leave_dispatch_recorder(monkeypatch)

    await gateway_mod._cleanup_voice_connection(7)

    assert holder["leaves"] == []
    assert dispatched == []


def _install_sweeper(monkeypatch, swept):
    """Run one sweeper iteration over ``swept`` then cancel its sleep."""
    import asyncio as asyncio_module

    import src.core.voice.signaling as signaling_module

    async def _sweep_stale_connections(*args, **kwargs):
        return list(swept)

    async def _cancel_sleep(delay):
        raise asyncio_module.CancelledError()

    monkeypatch.setattr(
        signaling_module, "sweep_stale_connections", _sweep_stale_connections
    )
    monkeypatch.setattr(
        gateway_mod,
        "asyncio",
        SimpleNamespace(
            sleep=_cancel_sleep, CancelledError=asyncio_module.CancelledError
        ),
    )


@pytest.mark.asyncio
async def test_stale_sweep_leaves_row_and_dispatches_voice_leave(monkeypatch):
    """A swept stale connection must not strand its membership.

    The core sweep only disconnects signaling. Without the gateway
    cleanup pass the ``voice_states`` row survived (blocking a
    same-channel rejoin) and peers were never sent the leave frame.
    """
    import asyncio as asyncio_module

    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(
            channel_id=55, joined_at=111, self_mute=True, self_deaf=False
        ),
    )
    dispatched = _install_leave_dispatch_recorder(monkeypatch)
    _install_sweeper(monkeypatch, [7])

    with pytest.raises(asyncio_module.CancelledError):
        await gateway_mod._voice_stale_connection_sweeper()

    assert holder["signaling"] == [7]
    assert holder["leaves"] == [7]
    assert holder["state"] is None
    assert len(dispatched) == 1
    assert dispatched[0]["user_id"] == 7
    assert dispatched[0]["channel_id_for_recipients"] == 55
    assert dispatched[0]["event_channel_id"] is None
    assert dispatched[0]["voice_state"].self_mute is True


@pytest.mark.asyncio
async def test_stale_sweep_without_swept_users_skips_cleanup(monkeypatch):
    """Nothing swept -> no voice teardown and no leave frame."""
    import asyncio as asyncio_module

    holder = _install_fake_voice(
        monkeypatch,
        state=SimpleNamespace(channel_id=55, joined_at=111),
    )
    dispatched = _install_leave_dispatch_recorder(monkeypatch)
    _install_sweeper(monkeypatch, [])

    with pytest.raises(asyncio_module.CancelledError):
        await gateway_mod._voice_stale_connection_sweeper()

    assert holder["signaling"] == []
    assert holder["leaves"] == []
    assert dispatched == []


@pytest.mark.asyncio
async def test_anonymous_disconnect_skips_cleanup(monkeypatch):
    async def _message_loop(connection, handler, dispatcher):
        return None

    voice, offline = await _run_endpoint(monkeypatch, _message_loop)

    assert voice == []
    assert offline == []
