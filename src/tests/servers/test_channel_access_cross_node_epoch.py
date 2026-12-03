"""Cross-node coherency of cached channel permission decisions.

The RBAC epoch that keys ``ChannelAccessCache`` decisions (and the soundboard,
member-role, server-owner and audience caches that fold it into their keys)
used to be process-local. A role/membership/override revocation committed on
worker A therefore left worker B replaying the old ALLOW until its TTL. The
epoch is now a SHARED counter, so every worker retires the same decision key.
These tests use an in-memory stand-in for the shared counter: no Valkey, no
clock advancement -- only scalar/attribute assertions.
"""

from src.core.servers.channel_access_cache import ChannelAccessCache

SERVER = 100
USER = 7
CHANNEL = 900
PERM = "messages.read"


class SharedCounter:
    """Stand-in for the shared Valkey epoch counters (one bus per cluster)."""

    def __init__(self):
        self.server = {}
        self.user = {}

    def bump(self, sid, uid):
        self.server[sid] = self.server.get(sid, 0) + 1
        if uid is not None:
            self.user[(sid, uid)] = self.user.get((sid, uid), 0) + 1
        return self.read(sid, uid)

    def read(self, sid, uid):
        return (
            self.server.get(sid, 0),
            self.user.get((sid, uid), 0) if uid is not None else 0,
        )


def _workers(bus):
    return (
        ChannelAccessCache(shared_epochs=bus),
        ChannelAccessCache(shared_epochs=bus),
    )


def test_remote_bump_retires_warm_grant_on_sibling_worker():
    bus = SharedCounter()
    writer, reader = _workers(bus)

    reader.put(SERVER, USER, CHANNEL, PERM, True)
    assert reader.get(SERVER, USER, CHANNEL, PERM) is True
    before = reader.version(SERVER, USER)

    # A membership/role revoke committed by another worker.
    writer.bump(SERVER, USER)

    after = reader.version(SERVER, USER)
    assert after != before
    # The old ALLOW is keyed to the old epoch and is now unreachable: the
    # reader must recompute from the authoritative resolver (fail closed).
    assert reader.get(SERVER, USER, CHANNEL, PERM) is None


def test_every_bump_changes_shared_version_monotonically():
    bus = SharedCounter()
    writer, reader = _workers(bus)

    v0 = reader.version(SERVER, USER)
    writer.bump(SERVER, USER)
    v1 = reader.version(SERVER, USER)
    reader.bump(SERVER, USER)
    v2 = reader.version(SERVER, USER)

    assert v1 > v0
    assert v2 > v1


def test_shared_backend_failure_degrades_to_local_fail_closed():
    class Broken:
        def bump(self, sid, uid):
            raise RuntimeError("valkey down")

        def read(self, sid, uid):
            raise RuntimeError("valkey down")

    cache = ChannelAccessCache(shared_epochs=Broken())
    v0 = cache.version(SERVER, USER)
    cache.put(SERVER, USER, CHANNEL, PERM, False)
    assert cache.get(SERVER, USER, CHANNEL, PERM) is False
    cache.bump(SERVER, USER)
    assert cache.version(SERVER, USER) > v0
    assert cache.get(SERVER, USER, CHANNEL, PERM) is None
