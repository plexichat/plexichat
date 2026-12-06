"""A failed broker invalidation must not drop the reaction render-L1.

``_invalidate_reaction_read_cache`` used to clear the in-process render LRU
unconditionally after calling ``invalidate_pattern`` for the shared
``reaction_read_api`` and ``messages_api`` namespaces, ignoring both results.
``invalidate_pattern`` fails closed: on a broker error the shared message-list
body stays live and reports no removal. A cleared render LRU then let the next
message-list read rehydrate a stale reaction pill from that shared body. Local
eviction is now conditional on both shared deletes succeeding (fail closed).
Stubs are in-process only -- no live Valkey and no sleeps.
"""

import fnmatch

import pytest

from src.api.routes import reactions
from src.api.routes.messages.render_cache import get_render_cache
from src.core.database.cache import operations
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

REACTION_KEY = "reaction_read_api:int:7"
PAGE_KEY = "messages_api:page:9"
RENDER_KEY = ("messages_api", 7, 9)


class _StubBroker:
    """In-process Valkey stand-in; ``ok`` gates whether delete succeeds."""

    def __init__(self, store, ok=False):
        self.store = dict(store)
        self.ok = ok
        self.delete_calls = []
        self.get_calls = []

    def keys(self, pattern):
        return [key for key in self.store if fnmatch.fnmatch(key, pattern)]

    def get(self, key):
        self.get_calls.append(key)
        return self.store.get(key)

    def get_json(self, key):
        self.get_calls.append(key)
        return self.store.get(key)

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        if not self.ok:
            raise ValkeyOperationError("broker unavailable")
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


@pytest.fixture
def broker(monkeypatch):
    client = _StubBroker({REACTION_KEY: "stale", PAGE_KEY: "stale-page"})
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    monkeypatch.setattr("src.core.database.valkey_available", lambda: True)
    render = get_render_cache()
    render.clear()
    yield client
    render.clear()


def test_failed_shared_delete_keeps_render_l1(broker):
    render = get_render_cache()
    render.put(RENDER_KEY, "stale-page")

    assert reactions._invalidate_reaction_read_cache() is False

    # Both authoritative deletes were attempted; neither reached the broker.
    assert len(broker.delete_calls) == 2
    assert broker.store[REACTION_KEY] == "stale"
    assert broker.store[PAGE_KEY] == "stale-page"
    # Local render L1 is retained, so a subsequent read is a pure L1 hit and
    # cannot rehydrate the stale pill from the still-live shared body.
    assert render.get(RENDER_KEY) == "stale-page"
    assert len(render) == 1
    assert broker.get_calls == []


def test_successful_retry_drops_render_l1(broker):
    render = get_render_cache()
    render.put(RENDER_KEY, "stale-page")

    assert reactions._invalidate_reaction_read_cache() is False
    assert render.get(RENDER_KEY) == "stale-page"

    broker.ok = True
    assert reactions._invalidate_reaction_read_cache() is True

    assert len(broker.delete_calls) == 4
    assert REACTION_KEY not in broker.store
    assert PAGE_KEY not in broker.store
    assert len(render) == 0


def test_no_broker_still_drops_render_l1(monkeypatch):
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    monkeypatch.setattr(operations, "is_available", lambda: False)
    monkeypatch.setattr(operations, "get_client", lambda: None)
    render = get_render_cache()
    render.clear()
    render.put(RENDER_KEY, "stale-page")

    assert reactions._invalidate_reaction_read_cache() is True
    assert len(render) == 0
