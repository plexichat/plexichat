"""Per-test isolation for the process-global registries tests can reach.

Two kinds of state live in module globals and both outlive a test unless
something puts them back:

``_live_leases`` is not a cache: every entry is a Valkey lease a worker owns
and must release. A test that claims one and leaves it registered makes a
later test's exact-count assertion fail -- pipeline 3088 put
``test_snowflake_valkey_coordination`` and
``test_snowflake_lease_release_on_shutdown`` on one shuffled worker and
``release_all()`` counted a third lease. That guard *fails* the offending
test at its own teardown, naming it, instead of letting the failure surface in
an unrelated file.

The TTL tiers -- ``src.core.database.cache.base._mem_cache`` and the named
``RAMCache`` objects in ``src.core.database.ram_cache._caches`` -- are caches,
so leaving an entry behind is not a bug in itself, but it is a way for one
test to hand the next one a warm value it never asked for: a cached
``has_perm:...`` or a reference table loaded from a rolled-back fixture DB
makes the reader skip the path it means to exercise. Those are *evicted*
after each test rather than failed, because a test populating a cache is
normal; what must not survive is the warmed state.

The remaining module-level mutable registries in ``src`` were audited and are
deliberately left alone:

* ``src.core.suite.sum._shared._WORKBOOK_SESSIONS`` -- live sqlite handles,
  but the ``db`` fixture closes and clears every session at teardown
  (``test_db_cleanup`` pins that).
* ``src.core.notifications.background._live_dispatchers`` -- appended once for
  the lazily created process-wide dispatcher, by design.
* ``src.utils.secretrefs.registry._instances`` / ``_cache`` and the
  websocket/webhook/push memo caches -- value caches reached only through
  their own accessors, with no cross-test ownership to unwind.
* ``_APPEND_LOCKS`` / ``_SIGNATURE_LOCKS`` -- lock registries keyed by
  resource and capped at a maximum size.

A new module-level dict/list/set in a runtime module should be added here (or
recorded above with why it needs no guard) so it is reviewed rather than
silently shared across tests.
"""

from __future__ import annotations

import sys
from typing import Iterator

import pytest

_LIVE_LEASES = "src.core.database.valkey_node_id"
_MEM_CACHE = "src.core.database.cache.base"
_RAM_CACHE = "src.core.database.ram_cache"


def _new_entries(before: dict, registry: dict) -> list:
    """Keys the test added, in registry order."""
    return [key for key in registry if key not in before]


def _evict_leaked_entries(module, before: dict) -> list:
    """Delete the mem-cache keys a test added, returning them.

    ``module.mem_cache_delete`` is used rather than a raw ``pop`` so the byte
    and size bookkeeping next to the cache stays consistent.
    """
    if module is None:
        return []
    leaked = _new_entries(before, module._mem_cache)
    for key in leaked:
        module.mem_cache_delete(key)
    return leaked


def _reset_ram_caches(module, before: set) -> list:
    """Clear every named RAM cache and drop the ones the test created.

    Reference-table caches reload from the database on the next read, so
    clearing is cheap and leaves no fixture-DB rows behind. Returns the names
    that were created during the test and are therefore dropped entirely.
    """
    if module is None:
        return []
    created = [name for name in module._caches if name not in before]
    for cache in list(module._caches.values()):
        cache.clear()
    for name in created:
        module._caches.pop(name, None)
    return created


@pytest.fixture(autouse=True)
def _live_lease_guard(request: pytest.FixtureRequest) -> Iterator[None]:
    """Fail when a test leaves a Snowflake node-id lease registered."""
    module = sys.modules.get(_LIVE_LEASES)
    before = dict(module._live_leases) if module is not None else {}
    yield
    module = sys.modules.get(_LIVE_LEASES)
    if module is None:
        return
    leaked = _new_entries(before, module._live_leases)
    if not leaked:
        return
    node_ids = sorted(getattr(lease, "node_id", "?") for lease in leaked)
    pytest.fail(
        f"{len(leaked)} Snowflake node-id lease(s) left registered by "
        f"{request.node.nodeid}: node id(s) {node_ids}. Call lease.release() "
        "on a claimed lease (or claim with start_refresh=False) so the "
        "process-wide _live_leases registry is left as the test found it; see "
        "src/tests/_conftest/registry_isolation.py.",
        pytrace=False,
    )


@pytest.fixture(autouse=True)
def _ttl_cache_guard() -> Iterator[None]:
    """Evict the in-process cache entries a test leaves behind."""
    mem = sys.modules.get(_MEM_CACHE)
    mem_before = dict(mem._mem_cache) if mem is not None else {}
    ram = sys.modules.get(_RAM_CACHE)
    ram_before = set(ram._caches) if ram is not None else set()
    yield
    _evict_leaked_entries(sys.modules.get(_MEM_CACHE), mem_before)
    _reset_ram_caches(sys.modules.get(_RAM_CACHE), ram_before)
