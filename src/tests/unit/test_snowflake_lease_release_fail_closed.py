"""Regression: a failed broker release must not free the lease locally.

Before the fix, ``NodeIdLease.release()`` set ``_active = False`` and
unregistered from the shared refresher *before* calling Valkey. A transient
broker error therefore left the local worker believing the Snowflake node id
was free while Valkey still held the lease -- a sibling could claim the slot
and the two workers would emit colliding ids. Local ownership must be
conditional on the broker call completing (fail closed), mirroring the
already-audited refresh path where a transient error never deactivates a
lease.
"""

import src.core.database.valkey_node_id as vni


class _StubClient:
    """In-process Valkey stand-in whose release can be forced to fail."""

    def __init__(self):
        self.store = {}
        self.fail_release = True
        self.eval_calls = 0
        self.delete_calls = 0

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
        self.delete_calls += 1
        return self.store.pop(key, None) is not None

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls += 1
        if self.fail_release:
            raise OSError("broker unavailable")
        key, token = keys[0], args[0]
        if self.store.get(key) == token:
            self.store.pop(key, None)
            return 1
        return 0


def _register(lease):
    # Register directly under the lock: no refresher thread and no sleeping.
    with vni._refresh_lock:
        vni._live_leases[lease] = 0.0


def _unregister_quietly(lease):
    with vni._refresh_lock:
        vni._live_leases.pop(lease, None)


def test_release_broker_error_keeps_local_ownership():
    client = _StubClient()
    lease = vni.claim_node_id(client, start_refresh=False)
    _register(lease)
    try:
        lease.release()

        # Broker call failed, so local state must NOT claim the slot is free.
        assert lease._active is True
        assert lease in vni._live_leases
        assert client.store.get(lease.key) == lease.token
        assert client.eval_calls == 1

        # Once the broker recovers, a retry confirming the delete is what
        # finally drops local ownership.
        client.fail_release = False
        lease.release()

        assert lease._active is False
        assert lease not in vni._live_leases
        assert client.store.get(lease.key) is None
    finally:
        _unregister_quietly(lease)


def test_release_broker_error_keeps_local_ownership_on_fallback_path():
    class _NoEvalStub(_StubClient):
        # getattr(client, "eval_lua", None) returns None -> GET + DELETE path.
        eval_lua = None

        def get(self, key):
            if self.fail_release:
                raise OSError("broker unavailable")
            return self.store.get(key)

    client = _NoEvalStub()
    lease = vni.claim_node_id(client, start_refresh=False)
    _register(lease)
    try:
        lease.release()

        assert lease._active is True
        assert lease in vni._live_leases
        assert client.store.get(lease.key) == lease.token
        assert client.delete_calls == 0

        client.fail_release = False
        lease.release()

        assert lease._active is False
        assert lease not in vni._live_leases
        assert client.store.get(lease.key) is None
        assert client.delete_calls == 1
    finally:
        _unregister_quietly(lease)
