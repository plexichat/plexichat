"""Typing DM audiences reload participant rows once per keystroke burst.

``_get_channel_recipients`` used to call ``messaging.get_participants`` on
every TYPING_START / TYPING_STOP frame for a DM: a full SELECT * over every
participant row plus a model rebuild per row, paid once per keystroke pause.
The projection is now memoized per (actor, conversation) for a short bounded
window. The actor stays in the key because ``get_participants`` is actor-gated
(a non-participant must not reuse another caller's audience), and the two-way
block filter is still applied on every read. Assertions are scalar call counts
and recipient values only -- no sleeps or wall-clock timing.
"""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import src.api as api
import src.api.websocket as ws
import src.api.websocket.handlers.presence as hp
from src.api.websocket.connection import Connection, ConnectionState

ACTOR = 1
OTHER = 2
BLOCKED = 3
DM = 9001


class _Messaging:
    """Counts the full-row participant reads the memo is meant to collapse."""

    def __init__(self, participants):
        self.participants = list(participants)
        self.lookups = 0

    def get_participants(self, user_id, conversation_id):
        self.lookups += 1
        return [SimpleNamespace(user_id=uid) for uid in self.participants]


class _Servers:
    def get_channel(self, channel_id, user_id):
        return None  # No server channel -> force the DM audience branch.

    def channel_exists(self, channel_id):
        return False


class _Relationships:
    def __init__(self, blocked):
        self.blocked = set(blocked)
        self.lookups = 0

    def get_all_blocked_ids(self, user_id):
        self.lookups += 1
        return list(self.blocked)


class _Presence:
    def __init__(self):
        self.starts = []

    def start_typing(self, user_id, channel_id):
        self.starts.append((user_id, channel_id))


def _conn(user_id):
    conn = Connection(websocket=Mock(), connection_id=f"typing-dm-{user_id}")
    conn.user_id = user_id
    conn.state = ConnectionState.READY
    return conn


def _wire(monkeypatch, messaging, relationships):
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    monkeypatch.setattr(api, "get_auth", lambda: None)

    dispatched = []

    class _Dispatcher:
        async def dispatch_event(self, event, user_ids):
            dispatched.append((event.event_type.value, list(user_ids)))
            return len(user_ids)

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: _Dispatcher())

    hp._typing_audience_cache.clear()
    hp._typing_username_cache.clear()
    hp.clear_typing_dm_participant_cache()
    return dispatched


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_dm_participant_rows_loaded_once_per_burst(monkeypatch):
    messaging = _Messaging([ACTOR, OTHER, BLOCKED])
    rel = _Relationships([BLOCKED])
    dispatched = _wire(monkeypatch, messaging, rel)
    handler = hp.PresenceHandler(presence_module=_Presence())

    for _ in range(8):
        await handler.handle_typing_start(_conn(ACTOR), {"channel_id": str(DM)})

    # Before the memo this was 8 (one full participant-row read per frame).
    assert messaging.lookups == 1, messaging.lookups
    # Identical sub-second repeats are coalesced to one dispatch (see
    # test_typing_dispatch_coalescing); the memo itself is still exercised
    # by the first frame.
    assert len(dispatched) == 1
    assert all(ids == [OTHER] for _t, ids in dispatched)


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_dm_participant_rows_survive_a_clock_bucket_boundary(monkeypatch):
    """A burst that straddles a wall-clock bucket still pays one load.

    The memo used a shared epoch key: the first frame after a bucket edge
    missed and reloaded every participant row, so an unlucky burst paid twice.
    The window is per entry now, so the boundary is invisible mid-burst.
    """
    messaging = _Messaging([ACTOR, OTHER])
    dispatched = _wire(monkeypatch, messaging, _Relationships([]))
    clock = [0.0]

    def tick():
        clock[0] += 0.2  # eight frames span well over the old 1 s bucket
        return clock[0]

    monkeypatch.setattr(hp._typing_dm_participants_cache, "_clock", tick)
    handler = hp.PresenceHandler(presence_module=_Presence())

    for _ in range(8):
        await handler.handle_typing_start(_conn(ACTOR), {"channel_id": str(DM)})

    assert messaging.lookups == 1, messaging.lookups
    assert len(dispatched) == 1


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_dm_participant_memo_is_per_actor(monkeypatch):
    """A different sender cannot reuse another actor's gated participant read."""
    messaging = _Messaging([ACTOR, OTHER])
    dispatched = _wire(monkeypatch, messaging, _Relationships([]))
    handler = hp.PresenceHandler(presence_module=_Presence())

    for uid in (ACTOR, OTHER, ACTOR, OTHER):
        await handler.handle_typing_start(_conn(uid), {"channel_id": str(DM)})

    assert messaging.lookups == 2, messaging.lookups
    # One dispatch per distinct actor; each actor's repeat is coalesced.
    assert len(dispatched) == 2


def test_dm_participant_cache_prune_is_exact_across_expiry_horizons():
    """Skipping the prune below the earliest expiry stays exact.

    ``put`` used to walk every entry on every call to drop expired ones.
    It now only walks once the earliest retained expiry has passed --
    front-popping (as in the epoch caches) would be wrong here, because a
    ``get`` moves an entry behind fresher ones without extending its
    per-entry window. Pin the equivalence: same-window puts retain every
    entry, and the first put past an entry's window drops exactly that
    entry even when a ``get`` refreshed its LRU position behind a fresh
    front entry.
    """
    now = [0.0]
    cache = hp._TypingDmParticipantsCache(
        max_entries=4096, ttl_seconds=10.0, clock=lambda: now[0]
    )

    cache.put(("a",), [1])
    now[0] = 9.0
    cache.put(("b",), [2])
    # Refresh "a" inside its window: it moves behind "b" in the LRU but
    # still expires at t=10, ahead of "b" (t=19).
    now[0] = 9.5
    assert cache.get(("a",)) == [1]
    # A same-window put must not drop any unexpired entry.
    cache.put(("c",), [3])
    assert cache.stats()["size"] == 3

    # First put at/after "a"'s expiry drops exactly "a".
    now[0] = 10.0
    cache.put(("d",), [4])
    assert cache.stats()["size"] == 3
    assert cache.get(("a",)) is None
    assert cache.get(("b",)) == [2]
    assert cache.get(("c",)) == [3]
    assert cache.get(("d",)) == [4]
    # The horizon tracks the next retained expiry ("b" at t=19).
    assert cache._earliest_expiry == 19.0


def test_dm_participant_cache_heap_prune_is_exact_when_staggered_and_overwritten():
    """Deadline-heap pruning drops exactly the expired set, never more.

    ``put`` used to walk the whole LRU (twice: delete expired, then
    recompute the earliest expiry) whenever the earliest retained expiry
    had passed. In a low-rate steady state whose retained span exceeds
    the TTL that recurs on nearly every put, because each recomputed
    earliest survivor expires within the next put interval. Expiry is
    now tracked by a deadline heap (as in the typing/heartbeat
    coalescers): only expired heap heads are popped, and stale items
    from overwrites are skipped by generation. Pin the equivalence:
    an overwritten entry survives its predecessor's deadline, and a
    long staggered put stream retains exactly the entries inside the
    TTL window.
    """
    now = [0.0]
    cache = hp._TypingDmParticipantsCache(
        max_entries=4096, ttl_seconds=10.0, clock=lambda: now[0]
    )

    # Overwrite "x" inside its window: the stale heap item at the old
    # deadline (t=10) must not delete the refreshed entry (expiry t=19).
    cache.put(("x",), [1])
    now[0] = 9.0
    cache.put(("x",), [2])
    now[0] = 10.0
    cache.put(("y",), [3])
    assert cache.stats()["size"] == 2
    assert cache.get(("x",)) == [2]
    assert cache.get(("y",)) == [3]
    assert cache._earliest_expiry == 19.0

    # Staggered stream at exact binary spacing (0.25s): after the put at
    # t=50 only entries stored inside (40, 50] survive -- 40 entries --
    # and the earliest retained expiry is 40.25 + 10.
    staggered = hp._TypingDmParticipantsCache(
        max_entries=4096, ttl_seconds=10.0, clock=lambda: now[0]
    )
    for i in range(1, 201):
        now[0] = i * 0.25
        staggered.put((i,), [i])
    assert staggered.stats()["size"] == 40
    assert staggered.get((160,)) is None
    assert staggered.get((161,)) == [161]
    assert staggered.get((200,)) == [200]
    assert staggered._earliest_expiry == 50.25
