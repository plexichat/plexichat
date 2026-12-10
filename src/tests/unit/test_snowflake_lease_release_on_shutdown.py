"""Regression: graceful shutdown must release the Snowflake node-id lease.

``PlexichatServer.cleanup`` closes the process-wide Valkey client, and the
only lease release used to be the ``atexit`` handler registered by
``NodeIdLease``. ``atexit`` runs *after* ``cleanup``, so on the normal
shutdown path the client is already closed: ``release()`` fails closed (by
design), keeps local ownership and leaves ``snowflake:node-lease:<id>`` in
Valkey until its TTL expires. A sibling worker starting right after this one
exited then cannot claim the id it just released.
"""

import pytest

import src.core.database.valkey_node_id as vni


@pytest.fixture(autouse=True)
def _isolate_live_leases():
    """Account only for the leases this test makes.

    ``_live_leases`` is process-wide: any earlier test that boots the startup
    coordination path registers a lease that outlives it, which used to make
    ``release_all()`` report that tenant as one of this test's two releases.
    """
    with vni._refresh_lock:
        saved = dict(vni._live_leases)
        vni._live_leases.clear()
    try:
        yield
    finally:
        with vni._refresh_lock:
            vni._live_leases.clear()
            vni._live_leases.update(saved)


class _LeaseClient:
    """In-memory Valkey stand-in exposing the lease primitives."""

    def __init__(self):
        self.store = {}

    def set_nx(self, key, value, ttl=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    def get(self, key):
        return self.store.get(key)

    def expire(self, key, ttl):
        return key in self.store

    def delete(self, key):
        return self.store.pop(key, None) is not None

    def eval_lua(self, script, keys=None, args=None):
        key, token = keys[0], args[0]
        if self.store.get(key) == token:
            self.store.pop(key, None)
            return 1
        return 0


def _register(lease):
    with vni._refresh_lock:
        vni._live_leases[lease] = 0.0


def _unregister_quietly(lease):
    with vni._refresh_lock:
        vni._live_leases.pop(lease, None)


def test_release_all_releases_registered_leases():
    client = _LeaseClient()
    first = vni.claim_node_id(client, start=0, start_refresh=False)
    second = vni.claim_node_id(client, start=1, start_refresh=False)
    _register(first)
    _register(second)
    try:
        assert vni.release_all() == 2

        assert client.store == {}
        assert first._active is False
        assert second._active is False
        assert first not in vni._live_leases
        assert second not in vni._live_leases
    finally:
        _unregister_quietly(first)
        _unregister_quietly(second)


def test_cleanup_releases_lease_before_closing_valkey(monkeypatch):
    from src.server.lifecycle import PlexichatServer

    import src.api.routes.version as version_routes
    import src.api.websocket as ws_module
    import src.core.database.valkey_client as valkey_module
    import src.core.database.valkey_node_id as node_id_module

    calls = []

    class _Client:
        def close(self):
            calls.append("close")

    monkeypatch.setattr(valkey_module, "get_client", lambda: _Client())
    monkeypatch.setattr(
        node_id_module, "release_all", lambda: calls.append("release") or 1
    )
    # Keep cleanup from mutating global server state or touching a live
    # gateway session manager.
    monkeypatch.setattr(version_routes, "get_server_state", lambda: None)
    monkeypatch.setattr(ws_module, "is_setup", lambda: False)

    server = PlexichatServer()
    server.db = None
    server.cleanup()

    assert calls == ["release", "close"]
