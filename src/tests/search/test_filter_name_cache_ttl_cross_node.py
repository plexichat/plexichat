"""Cross-node staleness bound for the search filter name caches.

``FilterProcessor`` is held for the process lifetime by the search manager,
and its ``_user_cache`` / ``_channel_cache`` mapped a username or channel
name to a snowflake id with no expiry -- only a size cap. A peer worker that
renamed a user or channel, deleted it, or freed the name for a new row (new
id) was therefore invisible here indefinitely: ``from:<name>`` kept
resolving to the previous owner's id and ``in:#<name>`` to the renamed or
deleted channel, for as long as this worker lived.

These tests pin the TTL bound (the same 30s window as the discovery
``CategoryManager`` cache): within one window the warm copy is served without
a database hit, past it the name is re-resolved, and a miss is never cached
so a peer-created user/channel is visible immediately.
"""

from __future__ import annotations

import pytest

from src.core.search.query.filters import (
    NAME_CACHE_TTL_SECONDS,
    FilterProcessor,
)

pytestmark = [pytest.mark.search, pytest.mark.unit]


class _FakeDB:
    """Mutable stand-in for the shared ``auth_users`` / ``srv_channels`` tables.

    Names are stored lower-cased, matching the ``COLLATE NOCASE`` lookups the
    processor issues. ``lookups`` records every query so tests can assert
    whether a resolution hit the database or the warm cache.
    """

    def __init__(self, users=None, channels=None):
        self.users = {name.lower(): uid for name, uid in (users or {}).items()}
        self.channels = {
            name.lower(): cid for name, cid in (channels or {}).items()
        }
        self.lookups = []

    def fetch_one(self, sql, params):
        self.lookups.append((sql, params))
        if "auth_users" in sql:
            uid = self.users.get(params[0].lower())
            return {"id": uid} if uid is not None else None
        if "srv_channels" in sql:
            cid = self.channels.get(params[0].lower())
            return {"id": cid} if cid is not None else None
        return None


def _processor(db):
    clock = {"now": 1000.0}
    processor = FilterProcessor(db, clock=lambda: clock["now"])
    return processor, clock


def test_name_cache_ttl_is_bounded():
    assert NAME_CACHE_TTL_SECONDS == 30.0


def test_peer_username_reuse_observed_within_one_ttl():
    db = _FakeDB(users={"alice": 111})
    processor, clock = _processor(db)

    assert processor._resolve_user("alice", caller_id=999) == 111
    assert len(db.lookups) == 1

    # A peer renames alice away and a new account takes the freed name. This
    # node's warm copy is still served inside the bound (the accepted
    # one-window staleness) and costs no database hit.
    db.users["alice"] = 222
    clock["now"] += 1.0
    assert processor._resolve_user("alice", caller_id=999) == 111
    assert len(db.lookups) == 1

    # Past the TTL the name is re-resolved to the new owner's id.
    clock["now"] += NAME_CACHE_TTL_SECONDS
    assert processor._resolve_user("alice", caller_id=999) == 222
    assert len(db.lookups) == 2


def test_peer_deleted_username_stops_resolving_after_ttl():
    db = _FakeDB(users={"alice": 111})
    processor, clock = _processor(db)
    assert processor._resolve_user("alice", caller_id=999) == 111

    del db.users["alice"]
    clock["now"] += NAME_CACHE_TTL_SECONDS + 1.0
    assert processor._resolve_user("alice", caller_id=999) is None


def test_peer_channel_rename_and_reuse_observed_after_ttl():
    db = _FakeDB(channels={"general": 10})
    processor, clock = _processor(db)

    assert processor._resolve_channel("#general") == 10
    assert len(db.lookups) == 1

    # Peer renames the channel and recreates one under the old name (new id).
    db.channels["general"] = 20
    clock["now"] += 1.0
    assert processor._resolve_channel("#general") == 10
    assert len(db.lookups) == 1

    clock["now"] += NAME_CACHE_TTL_SECONDS
    assert processor._resolve_channel("#general") == 20
    assert len(db.lookups) == 2

    # A later peer deletion is likewise observed within one window.
    del db.channels["general"]
    clock["now"] += NAME_CACHE_TTL_SECONDS + 1.0
    assert processor._resolve_channel("#general") is None


def test_unresolved_name_is_not_cached_so_peer_creation_is_immediate():
    db = _FakeDB()
    processor, clock = _processor(db)

    assert processor._resolve_user("alice", caller_id=999) is None
    assert processor._resolve_channel("general") is None

    # No TTL wait: a name a peer creates after our miss resolves on the next
    # query, matching the historical no-negative-caching behaviour.
    db.users["alice"] = 111
    db.channels["general"] = 10
    clock["now"] += 1.0
    assert processor._resolve_user("alice", caller_id=999) == 111
    assert processor._resolve_channel("general") == 10


def test_canonical_numeric_id_never_hits_database_even_after_expiry():
    db = _FakeDB()
    processor, clock = _processor(db)

    assert processor._resolve_user("424242", caller_id=999) == 424242
    assert not db.lookups

    # Expiry only costs a re-parse of the canonical id, never a lookup, and
    # the stored value keeps the historical raw-int shape.
    clock["now"] += NAME_CACHE_TTL_SECONDS + 1.0
    assert processor._resolve_user("424242", caller_id=999) == 424242
    assert not db.lookups
    assert processor._user_cache["424242"] == 424242


def test_hand_seeded_cache_entry_without_deadline_still_hits():
    # Tests/callers may pre-populate the dicts directly; an entry with no
    # recorded deadline keeps the historical behaviour (served as-is) rather
    # than being treated as expired.
    db = _FakeDB(users={"alice": 222})
    processor, _clock = _processor(db)
    processor._user_cache["alice"] = 111

    assert processor._resolve_user("alice", caller_id=999) == 111
    assert not db.lookups
