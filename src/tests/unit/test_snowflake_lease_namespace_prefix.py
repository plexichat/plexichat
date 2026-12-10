"""Snowflake node-id leases live in the repo's shared Valkey namespace.

The lease key used to be built from a bare ``snowflake:node-lease:`` prefix --
a plain ``foo:<id>`` key on the same broker as sibling cross-node state such
as ``plexichat:config:epoch`` and ``plexichat:events:cross_worker``. A stub or
raw client that does not apply the wrapper's ``key_prefix`` would write that
lease straight into the default keyspace, shared with other apps and
environments. This pins the canonical prefix and proves claim/refresh/release
all use the same namespaced key. In-process stub: no real Valkey, no sleeps.
"""

import pytest

from src.core.database import valkey_node_id as vni
from src.utils.common_utils.utils.config.epoch import EPOCH_KEY

pytestmark = pytest.mark.unit


class _StubValkey:
    """Records exact broker keys; no sockets, no sleeps."""

    def __init__(self):
        self.store = {}
        self.set_nx_keys = []
        self.eval_keys = []
        self.deleted = []

    def set_nx(self, key, value, ttl=None):
        self.set_nx_keys.append(key)
        if key in self.store:
            return False
        self.store[key] = value
        return True

    def get(self, key):
        return self.store.get(key)

    def expire(self, key, ttl):
        return key in self.store

    def delete(self, key):
        self.deleted.append(key)
        return self.store.pop(key, None) is not None

    def eval_lua(self, script, keys=None, args=None):
        self.eval_keys.extend(keys or [])
        # Execute the release script faithfully: release() must not fall
        # back to a trailing GET + DELETE once a script surface exists, so
        # the script's compare-and-delete is what removes the key here.
        if script == vni._RELEASE_LUA and (keys or args):
            key, token = keys[0], args[0]
            if self.store.get(key) == token:
                self.deleted.append(key)
                self.store.pop(key, None)
                return 1
            return 0
        return 1


def test_lease_prefix_uses_shared_namespace():
    assert vni.LEASE_PREFIX.startswith("plexichat:")
    assert vni.LEASE_PREFIX == "plexichat:snowflake:node-lease:"
    # Sibling cross-node state uses the same canonical namespace.
    assert EPOCH_KEY.startswith("plexichat:")


def test_claim_refresh_and_release_share_one_namespaced_key():
    client = _StubValkey()
    lease = vni.claim_node_id(client, start=0, start_refresh=False)

    expected = f"plexichat:snowflake:node-lease:{lease.node_id}"
    assert lease.key == expected
    assert client.set_nx_keys == [expected]
    assert client.store[expected] == lease.token

    # Refresh uses the same prefixed key: no bare key under a stub, no
    # double-prefix under the real wrapper (startswith check).
    assert vni.refresh_lease(lease) == "ok"
    assert client.eval_keys == [expected]

    # Invalidation targets the identical key.
    lease.release()
    assert client.deleted == [expected]
    assert client.get(expected) is None
