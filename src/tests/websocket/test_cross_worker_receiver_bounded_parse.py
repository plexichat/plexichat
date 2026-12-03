"""Receiver-side bounded parse for peer-published cross-worker envelopes.

The publisher ceiling only constrains events emitted through EventManager; a
peer can publish straight to the shared Valkey channel. These tests pin the
receiver's own byte/shape guard so an oversized or deeply nested envelope is
dropped before it can drive unbounded allocation or recursion, while a
legitimate wide audience still dispatches.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import src.api.websocket.__init__ as ws_init

pytestmark = pytest.mark.unit


@pytest.fixture
def receiver(monkeypatch):
    """A receiver with an isolated dispatcher and a stable worker identity."""
    dispatcher = AsyncMock()
    dispatcher.dispatch_remote_event = AsyncMock(return_value=1)
    monkeypatch.setattr(ws_init, "_dispatcher", dispatcher)
    monkeypatch.setattr(ws_init, "_get_worker_id", lambda: "receiver-worker")
    monkeypatch.setattr(
        ws_init,
        "_cross_worker_dedupe",
        SimpleNamespace(is_duplicate=lambda _event_id: False),
    )
    return dispatcher


def _envelope(**overrides):
    body = {
        "id": "peer:1",
        "t": "MESSAGE_CREATE",
        "d": {"content": "hello"},
        "u": [1, 2],
        "sw": "peer-worker",
        "scope": [444555666, 987654321],
    }
    body.update(overrides)
    return body


def _deliver(raw, receiver):
    asyncio.run(ws_init._handle_cross_worker_message(raw))
    return receiver.dispatch_remote_event.await_count


def test_oversized_envelope_is_dropped(receiver):
    raw = json.dumps(_envelope(d={"content": "x" * (300 * 1024)}))
    assert _deliver(raw, receiver) == 0


def test_deeply_nested_envelope_is_dropped(receiver):
    node = {"content": "leaf"}
    for _ in range(20):
        node = {"n": node}
    raw = json.dumps(_envelope(d=node))
    assert _deliver(raw, receiver) == 0


def test_wide_object_is_dropped(receiver):
    raw = json.dumps(_envelope(d={f"k{i}": i for i in range(200)}))
    assert _deliver(raw, receiver) == 0


def test_oversized_string_value_is_dropped(receiver):
    # Total frame stays under the byte ceiling; only the single string is too
    # large, so this isolates the per-string bound.
    raw = json.dumps(_envelope(d={"content": "y" * (100 * 1024)}))
    assert _deliver(raw, receiver) == 0


def test_non_object_envelope_is_dropped(receiver):
    assert _deliver(json.dumps([1, 2, 3]), receiver) == 0


def test_malformed_scope_still_dropped_fail_closed(receiver):
    raw = json.dumps(_envelope(scope={"server": 444555666}))
    assert _deliver(raw, receiver) == 0


def test_valid_envelope_still_dispatches(receiver):
    raw = json.dumps(_envelope())
    assert _deliver(raw, receiver) == 1
    args, kwargs = receiver.dispatch_remote_event.await_args
    assert args[0] == "MESSAGE_CREATE"
    assert args[1] == {"content": "hello"}
    assert kwargs["scope"] == [444555666, 987654321]


def test_legitimate_wide_audience_still_dispatches(receiver):
    audience = list(range(4096))
    raw = json.dumps(_envelope(u=audience))
    assert _deliver(raw, receiver) == 1
    args, _kwargs = receiver.dispatch_remote_event.await_args
    assert args[2] == audience
