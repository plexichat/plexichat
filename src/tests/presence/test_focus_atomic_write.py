"""Focus updates must be atomic across workers.

``presence:focus:<uid>`` carries a (channel_id, server_id) pair that is merged
into the caller's presence payload and drives notification suppression on every
worker. Writing the two fields as separate HSET round trips lets a sibling
worker observe -- or produce -- a torn pair: a competing focus update can land
between the two writes, leaving a channel id from one update paired with a
server id from another (a lost update on the shared hash). A single multi-field
HSET makes the transition atomic so every node sees whole states only.

Assertions are scalar/dictionary checks against an in-process double; no real
Valkey, no sleeps, no full suite.
"""

import pytest

import src.core.presence.manager.presence as presence_module
from src.core.presence.manager.presence import PresenceMixin


pytestmark = pytest.mark.unit


class _InterleavingClient:
    """Valkey double that injects a peer's competing focus write mid-write."""

    def __init__(self):
        self.hashes = {}
        self.expiries = {}
        self.hset_calls = []

    def hset(self, key, field, value):
        # Emulate the two-HSET legacy sequence: inject a sibling's COMPLETE
        # update between the first and the second single-field write.
        self.hset_calls.append((key, field, value))
        self.hashes.setdefault(key, {})[field] = str(value)
        if len(self.hset_calls) == 1:
            self.hashes[key]["channel_id"] = "99"
            self.hashes[key]["server_id"] = "8"

    def hmset(self, key, mapping):
        # One atomic HSET: no interleaving point exists here.
        self.hashes.setdefault(key, {}).update(
            {field: str(value) for field, value in mapping.items()}
        )

    def expire(self, key, ttl):
        self.expiries[key] = ttl

    def delete(self, key):
        self.hashes.pop(key, None)


class _Harness(PresenceMixin):
    def __init__(self):
        pass


@pytest.fixture
def focus_harness(monkeypatch):
    fake = _InterleavingClient()
    monkeypatch.setattr(presence_module, "valkey_available", lambda: True)
    monkeypatch.setattr(presence_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(presence_module, "cache_delete", lambda key: True)
    return _Harness(), fake


def test_focus_write_is_atomic_across_workers(focus_harness):
    pm, fake = focus_harness

    assert pm.set_focused_channel(42, channel_id=11, server_id=22) is True

    # The reader on any worker must see the complete new pair, never a mix of
    # our write and the interleaved peer write.
    assert fake.hashes["presence:focus:42"] == {
        "channel_id": "11",
        "server_id": "22",
    }
    assert fake.expiries["presence:focus:42"] == 3600
