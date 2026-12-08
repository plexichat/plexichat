"""The teardown script must not resurrect ``stats:total_connections`` without a TTL.

Registration already refreshes the shared gauge's 24h safety TTL (see
``test_stats_counter_ttl.py``), but the atomic unregister script still issued a
bare ``DECR``. When the counter had already expired -- the safety TTL itself, an
eviction under the documented ``allkeys-lru`` policy, or a broker restart --
``DECR`` re-created the key with NO expiry: the exact permanent-key leak the
safety TTL exists to prevent. It also drove the live-socket gauge negative.

The script is the unit under test here. The stub below asserts the operations
the production Lua must carry (a re-armed ``EXPIRE`` with the same bounded
window as registration, and a clamp so the gauge never goes negative), then
applies their documented effect. All assertions are scalar/attribute based; no
real Valkey and no sleeps are used.
"""

from types import SimpleNamespace

import pytest

from src.api.websocket import session as session_module
from src.api.websocket.session import (
    SessionManager,
    connection_info_key,
    connection_registry_key,
)

pytestmark = pytest.mark.unit

USER_ID = 7
CONN_ID = "conn-gauge-1"
WORKER = "worker-a"
INFO_KEY = connection_info_key(CONN_ID)
COUNTER_KEY = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
REGISTRY_KEY = connection_registry_key(USER_ID)
MEMBER = f"{WORKER}:{CONN_ID}"


class _GaugeValkey:
    """In-process model of the teardown script's counter maintenance.

    ``counter=None`` models an absent counter key (expired safety TTL, LRU
    eviction, or a broker restart) that a bare ``DECR`` would re-create at -1
    with no expiry.
    """

    worker_id = WORKER

    def __init__(self, counter=None):
        self.info = {INFO_KEY: {"worker": WORKER}}
        self.counter = counter
        self.counter_ttl = None
        self.members = {MEMBER}

    def eval_lua(self, script, keys=None, args=None):
        info_key, counter_key, registry_key = keys
        assert (info_key, counter_key, registry_key) == (
            INFO_KEY,
            COUNTER_KEY,
            REGISTRY_KEY,
        )
        # Teardown must re-arm the same bounded safety TTL registration sets,
        # not leave DECR's re-created key persistent.
        assert "EXPIRE" in script
        assert str(session_module.TOTAL_CONNECTIONS_STATS_TTL_S) in script

        self.info.pop(info_key, None)
        remaining = (self.counter or 0) - 1
        if remaining < 0:
            # The gauge is clamped at zero instead of going negative.
            assert "SET" in script
            remaining = 0
        self.counter = remaining
        self.counter_ttl = session_module.TOTAL_CONNECTIONS_STATS_TTL_S
        self.members.discard(args[0])
        return 1


def _manager(monkeypatch, stub):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    return SessionManager()


def _held(mgr):
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}
    return conn


def test_unregister_after_counter_expired_does_not_leave_persistent_key(monkeypatch):
    stub = _GaugeValkey(counter=None)
    mgr = _manager(monkeypatch, stub)
    conn = _held(mgr)

    assert mgr.remove_connection(CONN_ID) is conn

    # DECR on the missing key is clamped to an honest baseline, and the
    # bounded safety TTL is re-armed instead of leaving a TTL-less key.
    assert stub.counter == 0
    assert stub.counter_ttl == session_module.TOTAL_CONNECTIONS_STATS_TTL_S


def test_unregister_rearms_safety_ttl_on_live_counter(monkeypatch):
    stub = _GaugeValkey(counter=3)
    mgr = _manager(monkeypatch, stub)
    conn = _held(mgr)

    assert mgr.remove_connection(CONN_ID) is conn

    assert stub.counter == 2
    assert stub.counter_ttl == session_module.TOTAL_CONNECTIONS_STATS_TTL_S


def test_teardown_script_keeps_owner_guard_and_bounded_ttl():
    script = session_module._UNREGISTER_CONNECTION_LUA
    # The owner-token guard and the three related mutations are unchanged.
    assert "HGET" in script and "'worker'" in script
    assert "DEL" in script and "DECR" in script and "SREM" in script
    # The TTL re-arm uses the same bounded window as the registration path.
    assert "EXPIRE" in script
    assert str(session_module.TOTAL_CONNECTIONS_STATS_TTL_S) in script
