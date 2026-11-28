"""Receiver-side schema bounds for peer-published cross-worker envelopes.

The generic bounded decoder (byte ceiling, nesting, key/string widths,
sequence length) cannot know the envelope's own schema. A peer publishing
straight to the shared Valkey channel can therefore send a small object whose
routing fields have the wrong types, which previously reached the dedupe
registry, ordering watermark and dispatcher unchecked. These tests pin the
new bounded, fail-closed schema decoder on the in-process receive path: no
real Valkey and no timing/sleeps are involved.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import src.api.websocket.__init__ as ws_init
from src.api.websocket.boundaries import (
    HardeningViolation,
    decode_cross_worker_event,
)
from src.core.security.hardening import HardeningViolation as CoreHardeningViolation

pytestmark = pytest.mark.unit


@pytest.fixture
def receiver(monkeypatch):
    dispatcher = AsyncMock()
    dispatcher.dispatch_remote_event = AsyncMock(return_value=1)
    monkeypatch.setattr(ws_init, "_dispatcher", dispatcher)
    monkeypatch.setattr(ws_init, "_get_worker_id", lambda: "receiver-worker")
    monkeypatch.setattr(
        ws_init,
        "_cross_worker_dedupe",
        SimpleNamespace(is_duplicate=lambda _eid: False, is_stale=lambda _k, _v: False),
    )
    return dispatcher


def _envelope(**overrides):
    body = {
        "id": "peer:1",
        "ts": 1000,
        "t": "MESSAGE_CREATE",
        "d": {"content": "hello"},
        "u": [1, 2],
        "sw": "peer-worker",
        "scope": [7, 555],
    }
    body.update(overrides)
    return body


def _deliver(receiver, **overrides):
    asyncio.run(
        ws_init._handle_cross_worker_message(json.dumps(_envelope(**overrides)))
    )
    return receiver.dispatch_remote_event.await_count


def test_non_list_audience_is_dropped(receiver):
    assert _deliver(receiver, u="user-1") == 0
    assert _deliver(receiver, u={"1": True}) == 0
    assert _deliver(receiver, u=42) == 0


def test_non_scalar_audience_member_is_dropped(receiver):
    assert _deliver(receiver, u=[1, {"id": 2}]) == 0
    assert _deliver(receiver, u=[None]) == 0
    assert _deliver(receiver, u=[True]) == 0


def test_non_object_event_data_is_dropped(receiver):
    assert _deliver(receiver, d=["content"]) == 0
    assert _deliver(receiver, d="content") == 0


def test_non_string_event_type_is_dropped(receiver):
    assert _deliver(receiver, t=7) == 0
    assert _deliver(receiver, t={"name": "MESSAGE_CREATE"}) == 0


def test_non_text_identity_fields_are_dropped(receiver):
    assert _deliver(receiver, sw=7) == 0
    assert _deliver(receiver, id=[]) == 0


def test_invalid_order_stamp_is_dropped(receiver):
    assert _deliver(receiver, ts="1000") == 0
    assert _deliver(receiver, ts=True) == 0
    assert _deliver(receiver, ts=-1) == 0
    assert _deliver(receiver, ts=(1 << 64)) == 0


def test_malformed_scope_shape_is_dropped(receiver):
    assert _deliver(receiver, scope=[1, 2, 3]) == 0
    assert _deliver(receiver, scope=["x", 2]) == 0
    assert _deliver(receiver, scope=[None, True]) == 0


def test_oversized_audience_is_dropped(receiver):
    assert _deliver(receiver, u=list(range(9000))) == 0


def test_valid_envelope_still_dispatches(receiver):
    assert _deliver(receiver) == 1
    args, kwargs = receiver.dispatch_remote_event.await_args
    assert args[0] == "MESSAGE_CREATE"
    assert args[1] == {"content": "hello"}
    assert args[2] == [1, 2]
    assert kwargs["scope"] == [7, 555]


def test_legacy_envelope_without_optional_fields_still_dispatches(receiver):
    raw = json.dumps(
        {"t": "MESSAGE_CREATE", "d": {"content": "hi"}, "u": ["u1"], "sw": "peer"}
    )
    asyncio.run(ws_init._handle_cross_worker_message(raw))
    assert receiver.dispatch_remote_event.await_count == 1


def test_decoder_rejects_bad_schema_and_returns_good_one():
    assert HardeningViolation is CoreHardeningViolation
    with pytest.raises(HardeningViolation):
        decode_cross_worker_event(json.dumps(_envelope(u={"1": 1})))
    with pytest.raises(HardeningViolation):
        decode_cross_worker_event(json.dumps(_envelope(ts=-5)))
    payload = decode_cross_worker_event(json.dumps(_envelope()))
    assert payload["t"] == "MESSAGE_CREATE"
    assert payload["u"] == [1, 2]
