"""Regression: releasing a node-id lease must not delete another node's claim.

``NodeIdLease.release()`` used a non-atomic GET-then-DELETE. If the lease
expires and is reclaimed by another node between those two calls, the late
releaser deletes the new owner's claim -- permanently losing that node's lease
and allowing a third node to claim the same Snowflake id. Release must use an
atomic owner-validated compare-and-delete, like the lock primitive does.
"""

import src.core.database.valkey_node_id as vni


class _AtomicLeaseClient:
    """Client whose eval_lua performs an atomic compare-and-delete."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.eval_scripts: list[str] = []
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
        self.eval_scripts.append(script)
        key, token = keys[0], args[0]
        if self.store.get(key) == token:
            self.store.pop(key, None)
            return 1
        return 0


class TestNodeIdLeaseAtomicRelease:
    def test_release_uses_atomic_owner_validated_delete(self):
        client = _AtomicLeaseClient()
        lease = vni.claim_node_id(client, start_refresh=False)

        lease.release()

        assert client.store.get(lease.key) is None
        assert lease._active is False
        assert len(client.eval_scripts) == 1
        assert client.eval_scripts[0] == vni._RELEASE_LUA
        assert client.delete_calls == 0

    def test_release_never_falls_back_to_get_delete_after_script(self):
        """A script-surface client must never see a trailing GET+DELETE.

        ``release()`` used to run the atomic script and THEN unconditionally
        GET + DELETE when the stored value still equalled our token. For a
        client whose ``eval_lua`` reports ownership without executing the
        script (the lightweight doubles used across this suite), that
        trailing pair is a plain check-then-delete: the lease can expire
        and be reclaimed by a sibling between the GET and the DELETE, and
        the unconditional DELETE frees the successor's claim -- the exact
        race ``_RELEASE_LUA`` was added to close. When a script surface
        exists, the atomic script IS the release: no GET, no DELETE.
        """

        class _NonExecutingEvalClient(_AtomicLeaseClient):
            def __init__(self) -> None:
                super().__init__()
                self.get_calls = 0

            def get(self, key):
                self.get_calls += 1
                return super().get(key)

            def eval_lua(self, script, keys=None, args=None):
                # Reports ownership like the real script, but does not
                # mutate the store -- the shape that made the old trailing
                # GET + DELETE reachable.
                self.eval_scripts.append(script)
                return 1 if self.store.get(keys[0]) == args[0] else 0

        client = _NonExecutingEvalClient()
        lease = vni.claim_node_id(client, start_refresh=False)

        lease.release()

        assert len(client.eval_scripts) == 1
        assert client.eval_scripts[0] == vni._RELEASE_LUA
        assert client.get_calls == 0
        assert client.delete_calls == 0
        assert lease._active is False

    def test_stale_releaser_does_not_delete_reclaimed_lease(self):
        client = _AtomicLeaseClient()
        lease = vni.claim_node_id(client, start_refresh=False)
        # The lease expired and another node reclaimed this exact slot.
        client.store[lease.key] = "claimed-by-another-node"

        lease.release()

        assert client.store[lease.key] == "claimed-by-another-node"
        assert lease._active is False
        assert client.delete_calls == 0
