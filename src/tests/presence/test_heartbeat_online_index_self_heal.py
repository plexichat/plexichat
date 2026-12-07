"""A heartbeat must repair a missing member in the shared online index.

``presence:online_users`` is a Valkey SET shared by every worker. Membership
is written only on a status *transition* (``_update_valkey_presence``); the
heartbeat path used to only extend the whole-key TTL when ``SISMEMBER`` was
already true. If the shared index loses a member without an OFFLINE
transition -- broker restart/flush, key eviction, a bounded ghost prune racing
the heartbeat, or a sibling worker's startup sweep -- the still-connected user
was never re-added and online friend/member queries omitted them
indefinitely. The heartbeat now reconciles membership against the
authoritative persisted status.

Assertions are scalar/attribute based; no real Valkey, no real database and
no sleeps.
"""

from types import SimpleNamespace

import pytest

import src.core.presence.manager.presence as presence_module
import src.core.presence.manager.status as status_module
from src.core.presence.manager.presence import PresenceMixin
from src.core.presence.manager.status import StatusMixin

pytestmark = pytest.mark.unit

USER = 4242
SET_KEY = "presence:online_users"
TIMEOUT_MS = 300_000


class FakeValkey:
    """In-process double for the shared online-users SET."""

    def __init__(self, members=()):
        self.members = {str(m) for m in members}
        self.expires = []
        self.sadds = []
        self.srems = []

    def sismember(self, key, member):
        assert key == SET_KEY
        return member in self.members

    def expire(self, key, ttl):
        self.expires.append((key, ttl))

    def sadd(self, key, member):
        self.sadds.append((key, member))
        self.members.add(member)

    def srem(self, key, member):
        self.srems.append((key, member))
        self.members.discard(member)


class FakeDB:
    """Presence row source: last_seen for the throttle, status for repair."""

    def __init__(self, status, last_seen):
        self.status = status
        self.last_seen = last_seen
        self.status_reads = 0
        self.updates = 0

    def fetch_one(self, sql, params=()):
        lowered = sql.lower()
        if "last_seen from pres_presence" in lowered:
            return {"last_seen": self.last_seen}
        if "status from pres_presence" in lowered:
            self.status_reads += 1
            return {"status": self.status}
        return None

    def execute(self, sql, params=()):
        self.updates += 1
        return SimpleNamespace(rowcount=1)


class _Harness(StatusMixin, PresenceMixin):
    """The production mixin pair with the DB/cache plumbing stubbed out."""

    def __init__(self, db, client, now=100_000):
        self._db = db
        self._client = client
        self._now = now
        self._presence_timeout_ms = TIMEOUT_MS

    def _validate_user(self, user_id):
        return None

    def _get_timestamp(self):
        return self._now

    def _ensure_presence_record(self, user_id):
        return None

    def _reseed_presence_cache(self, user_id):
        return object()

    def _revalidate_online_users_set(self):
        return None


def _harness(monkeypatch, client, status, last_seen):
    # The heartbeat entry point lives in presence.py while the index helper
    # lives in status.py; each module holds its own imported name.
    for module in (presence_module, status_module):
        monkeypatch.setattr(module, "valkey_available", lambda: True)
        monkeypatch.setattr(module, "get_valkey_client", lambda: client)
    return _Harness(FakeDB(status, last_seen), client)


def test_heartbeat_readds_live_member_missing_from_shared_set(monkeypatch):
    """Throttled heartbeat still repairs a dropped online-index member."""
    client = FakeValkey()
    pm = _harness(monkeypatch, client, "online", last_seen=99_000)

    pm.update_last_seen(USER)

    assert (SET_KEY, str(USER)) in client.sadds
    assert client.expires
    assert client.expires[-1] == (SET_KEY, TIMEOUT_MS // 1000)
    # The DB write stayed throttled; only the index was repaired.
    assert pm._db.updates == 0


def test_heartbeat_readds_member_on_real_write_path(monkeypatch):
    """A full heartbeat write also re-asserts membership, not just the TTL."""
    client = FakeValkey()
    pm = _harness(monkeypatch, client, "dnd", last_seen=0)

    pm.update_last_seen(USER)

    assert (SET_KEY, str(USER)) in client.sadds
    assert client.expires[-1] == (SET_KEY, TIMEOUT_MS // 1000)
    assert pm._db.updates == 1


def test_present_member_only_extends_ttl(monkeypatch):
    """The hot path stays one probe: no status read for a present member."""
    client = FakeValkey(members=[USER])
    pm = _harness(monkeypatch, client, "online", last_seen=99_000)

    pm.update_last_seen(USER)

    assert client.sadds == []
    assert client.expires == [(SET_KEY, TIMEOUT_MS // 1000)]
    assert pm._db.status_reads == 0


@pytest.mark.parametrize("status", ["invisible", "offline"])
def test_non_visible_status_is_never_readded(monkeypatch, status):
    """Invisible/offline users must not become discoverable via heartbeat."""
    client = FakeValkey()
    pm = _harness(monkeypatch, client, status, last_seen=99_000)

    pm.update_last_seen(USER)

    assert client.sadds == []
    assert (SET_KEY, str(USER)) in client.srems
