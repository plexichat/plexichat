"""Per-test leak guard for process-global ownership registries.

``_live_leases`` is not a cache: every entry is a Valkey lease a worker owns
and must release. A test that claims one and leaves it registered makes a
later test's exact-count assertion fail -- pipeline 3088 put
``test_snowflake_valkey_coordination`` and
``test_snowflake_lease_release_on_shutdown`` on one shuffled worker and
``release_all()`` counted a third lease. This guard names the offending test
at its own teardown instead of letting the failure surface in an unrelated
file.

The other module-level mutable registries in ``src`` were audited and are
deliberately not guarded here:

* ``src.core.suite.sum._shared._WORKBOOK_SESSIONS`` -- live sqlite handles,
  but the ``db`` fixture closes and clears every session at teardown
  (``test_db_cleanup`` pins that).
* ``src.core.notifications.background._live_dispatchers`` -- appended once for
  the lazily created process-wide dispatcher, by design.
* ``src.utils.secretrefs.registry._instances`` / ``_cache``,
  ``src.core.database.ram_cache._caches``,
  ``src.core.database.cache.base._mem_cache`` and the websocket/webhook/push
  memo caches -- value caches with TTLs and bounded eviction, not ownership.
* ``_APPEND_LOCKS`` / ``_SIGNATURE_LOCKS`` -- lock registries keyed by
  resource and capped at a maximum size.

A new module-level dict/list/set in a runtime module should be added here (or
recorded above with why it is not an ownership registry) so it is reviewed
rather than silently shared across tests.
"""

from __future__ import annotations

import sys
from typing import Iterator

import pytest

_LIVE_LEASES = "src.core.database.valkey_node_id"


def _new_entries(before: dict, registry: dict) -> list:
    """Keys the test added, in registry order."""
    return [key for key in registry if key not in before]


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
