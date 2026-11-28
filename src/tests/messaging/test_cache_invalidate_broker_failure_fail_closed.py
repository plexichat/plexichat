"""A failed broker cache delete must not drop local cache ownership.

``BaseService._cache_invalidate`` used to pop the in-process ``self._cache``
entry first and only then issue the authoritative Valkey ``cache_delete``.
``_cache_get`` rehydrates a local miss from Valkey, so when the broker delete
failed the shared copy stayed live while local state was gone: the very next
read (on this worker or a sibling) resurrected a value the caller had already
asked to invalidate. Local ownership is now conditional on broker success,
mirroring the session/node-id release paths already hardened for multi-node
scaling. Stubs are in-process only -- no live Valkey and no sleeps.
"""

import pytest

import src.core.database as db
from src.core.messaging.services.base import BaseService

pytestmark = pytest.mark.unit

KEY = ("participants", 42)
BROKER_KEY = f"msg_cache:BaseService:{KEY}"


def _service(value="stale"):
    svc = object.__new__(BaseService)
    # A live (unexpired) local entry, exactly like _cache_set would leave.
    svc._cache = {KEY: (value, 1e12)}
    return svc


def _patch_broker(monkeypatch, broker):
    """In-process Valkey stand-in; ``ok`` gates whether delete succeeds."""
    state = {"ok": False, "calls": []}

    def fake_delete(key):
        state["calls"].append(key)
        if state["ok"]:
            broker.pop(key, None)
            return True
        return False

    monkeypatch.setattr(db, "valkey_available", lambda: True)
    monkeypatch.setattr(db, "cache_delete", fake_delete)
    return state


def test_broker_delete_failure_keeps_local_cache_ownership(monkeypatch):
    broker = {BROKER_KEY: "stale"}
    state = _patch_broker(monkeypatch, broker)
    svc = _service()

    svc._cache_invalidate(KEY)

    # The authoritative delete was attempted against the shared key and failed.
    assert state["calls"] == [BROKER_KEY]
    assert broker[BROKER_KEY] == "stale"
    # Local ownership is retained so the delete can be retried; no divergence.
    assert svc._cache[KEY][0] == "stale"

    # A successful retry is what finally drops the local entry.
    state["ok"] = True
    svc._cache_invalidate(KEY)

    assert state["calls"] == [BROKER_KEY, BROKER_KEY]
    assert BROKER_KEY not in broker
    assert KEY not in svc._cache


def test_failed_delete_keeps_local_authority_without_broker_rehydration(monkeypatch):
    broker = {BROKER_KEY: "stale"}
    _patch_broker(monkeypatch, broker)
    svc = _service(value="local-live")

    svc._cache_invalidate(KEY)

    # The retained local entry stays authoritative and is served directly;
    # the stale broker copy is not consulted on this read.
    assert svc._cache[KEY][0] == "local-live"
    assert svc._cache_get(KEY) == "local-live"


def test_no_broker_tier_drops_local_cache_entry(monkeypatch):
    monkeypatch.setattr(db, "valkey_available", lambda: False)
    svc = _service()

    svc._cache_invalidate(KEY)

    # With no shared tier to reconcile, the local entry is dropped as before.
    assert KEY not in svc._cache
