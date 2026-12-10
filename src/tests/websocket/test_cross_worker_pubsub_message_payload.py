"""The cross-worker listener must read the broker's real payload field.

``glide_sync.PubSubMsg`` exposes an incoming message as ``message`` (str or
bytes). The poll loop only looked for ``payload`` and otherwise fell back to
``str(msg)`` -- the dataclass repr -- so every cross-worker event reached the
bounded envelope decoder as a non-JSON string and was dropped. Multi-node
gateway delivery was silently dead: local fan-out worked, siblings never
received anything.

These tests pin the payload extraction for the real shapes and drive one
message through the poll loop into the dispatcher. No real Valkey, no sleeps,
scalar/attribute assertions only.
"""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import src.api.websocket.__init__ as ws_mod
import utils.config as config_module
from src.core.events.dedupe import CrossWorkerDedupe

pytestmark = pytest.mark.unit


def _envelope() -> str:
    return json.dumps(
        {
            "id": "worker-b:0123456789abcdef",
            "ts": 10,
            "t": "MESSAGE_CREATE",
            "d": {"id": "42"},
            "u": [123],
            "sw": "worker-b",
            "scope": [None, None],
        }
    )


@pytest.mark.parametrize(
    "message",
    [
        SimpleNamespace(message=_envelope()),
        SimpleNamespace(payload=_envelope()),
        SimpleNamespace(message=_envelope().encode("utf-8")),
        _envelope(),
        _envelope().encode("utf-8"),
    ],
)
def test_payload_text_is_extracted_from_every_message_shape(message):
    assert ws_mod._pubsub_message_text(message) == _envelope()


def test_undecodable_bytes_fail_closed():
    assert ws_mod._pubsub_message_text(SimpleNamespace(message=b"\xff")) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("as_bytes", [False, True])
async def test_poll_loop_dispatches_glide_style_message(monkeypatch, as_bytes):
    """One ``PubSubMsg``-shaped message reaches the dispatcher.

    Before the fix this loop extracted the dataclass repr instead, so the
    decoder rejected it and ``dispatch_remote_event`` was never called.
    """
    text = _envelope()
    message = SimpleNamespace(
        message=text.encode("utf-8") if as_bytes else text,
        channel="plexichat:events:cross_worker",
        pattern=None,
    )
    stop = threading.Event()

    class _Client:
        def __init__(self):
            self._pending = message
            self.subscribed = None
            self.closed = False

        def subscribe(self, channels):
            self.subscribed = set(channels)

        def try_get_pubsub_message(self):
            if self._pending is None:
                return None
            pending, self._pending = self._pending, None
            # The poll loop's own exit condition: one delivered message is
            # enough to prove the path, no sleep or timeout is involved.
            stop.set()
            return pending

        def close(self):
            self.closed = True

    client = _Client()
    dispatcher = SimpleNamespace(dispatch_remote_event=AsyncMock(return_value=1))

    monkeypatch.setattr(ws_mod, "_create_pubsub_client", lambda _cfg: client)
    monkeypatch.setattr(ws_mod, "_dispatcher", dispatcher)
    monkeypatch.setattr(
        ws_mod, "_session_manager", SimpleNamespace(worker_id="worker-a")
    )
    monkeypatch.setattr(ws_mod, "_cross_worker_dedupe", CrossWorkerDedupe())
    monkeypatch.setattr(ws_mod, "_cross_worker_stop", stop)
    monkeypatch.setattr(ws_mod, "_record_system_alert", lambda *a, **k: None)
    # Register the listener-health globals for restore after the loop writes
    # them (monkeypatch restores the pre-test values regardless of the write).
    for name in ("_listener_status", "_listener_backoff_sec", "_listener_poll_count"):
        monkeypatch.setattr(ws_mod, name, getattr(ws_mod, name))
    monkeypatch.setattr(
        config_module,
        "get",
        lambda key, default=None: (
            {"enabled": True, "key_prefix": "plexichat:"}
            if key in ("valkey", "redis")
            else default
        ),
    )

    await ws_mod._cross_worker_poll_loop()

    assert client.subscribed == {"plexichat:events:cross_worker"}
    assert client.closed is True
    dispatcher.dispatch_remote_event.assert_awaited_once_with(
        "MESSAGE_CREATE", {"id": "42"}, [123], scope=[None, None]
    )
