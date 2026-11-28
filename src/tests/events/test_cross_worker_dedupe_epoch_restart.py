"""Regression: cross-worker dedupe verdicts are epoch-scoped across a restart.

A registry keyed only on the raw event id suppresses a legitimate re-delivery
when a restarted worker re-uses an id for the same event type: the old
incarnation's id is still live in the receiving worker's bounded TTL window.
Seen ids are now scoped by a worker generation that advances on identity
rebind, dropping old-epoch entries instead of retaining them forever.

In-process only: a recording stand-in for Valkey, no server, no sleeps, and
scalar/attribute assertions.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api.websocket.__init__ as ws_mod
from src.core.events.dedupe import CrossWorkerDedupe
from src.core.events.manager import EventManager

pytestmark = pytest.mark.unit


def _envelope(event_id, stamp=1000):
    return json.dumps(
        {
            "id": event_id,
            "ts": stamp,
            "t": "MESSAGE_CREATE",
            "d": {"content": "x"},
            "u": [101],
            "sw": "peer-A",
            "scope": [None, None],
        }
    )


def test_reused_id_is_a_new_event_after_epoch_bump():
    cache = CrossWorkerDedupe(max_entries=8, ttl_sec=300.0)

    assert cache.is_duplicate("worker-A:reused") is False
    assert cache.is_duplicate("worker-A:reused") is True
    assert cache.metrics()["duplicates"] == 1

    # A worker restart / identity rebind advances the generation.
    assert cache.bump_epoch() == 1
    assert cache.metrics()["epoch"] == 1

    # Same event type, same id, new incarnation: legitimate re-delivery.
    assert cache.is_duplicate("worker-A:reused") is False
    assert cache.is_duplicate("worker-A:reused") is True

    # True duplicates inside each epoch are still collapsed, and the
    # registry stays bounded (old-epoch entries are dropped, not retained).
    assert cache.metrics()["size"] == 1
    assert cache.metrics()["max"] == 8


def test_epoch_bump_frees_bounded_old_epoch_entries():
    cache = CrossWorkerDedupe(max_entries=4, ttl_sec=300.0)
    for i in range(100):
        cache.remember(f"evt-{i}")
    assert cache.metrics()["size"] == 4
    assert cache.metrics()["max"] == 4

    assert cache.bump_epoch() == 1
    assert cache.metrics()["size"] == 0
    assert cache.is_duplicate("evt-0") is False
    assert cache.metrics()["size"] == 1


@pytest.mark.asyncio
async def test_receiver_dispatches_reused_id_after_worker_rebind(monkeypatch):
    dedupe = CrossWorkerDedupe(max_entries=8, ttl_sec=300.0)
    dispatcher = MagicMock()
    dispatcher.dispatch_remote_event = AsyncMock(return_value=1)
    monkeypatch.setattr(ws_mod, "_dispatcher", dispatcher)
    monkeypatch.setattr(ws_mod, "_get_worker_id", lambda: "receiver-worker")
    monkeypatch.setattr(ws_mod, "_cross_worker_dedupe", dedupe)

    raw = _envelope("worker-A:reused")
    await ws_mod._handle_cross_worker_message(raw)
    await ws_mod._handle_cross_worker_message(raw)
    assert dispatcher.dispatch_remote_event.await_count == 1

    # The publishing worker rebinds its identity (a restart) and legitimately
    # re-emits the same event type with the same id.
    manager = EventManager()
    manager.set_cross_worker_dedupe(dedupe)
    manager.set_worker_id("worker-B")
    assert manager._worker_id == "worker-B"
    assert dedupe.metrics()["epoch"] == 1

    await ws_mod._handle_cross_worker_message(raw)
    assert dispatcher.dispatch_remote_event.await_count == 2
