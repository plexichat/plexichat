"""The expiry sweep batches its writes and invalidates the read cache once.

Regression for the poll-expiry background sweep.  Before the fix a due batch
of N polls issued N single-row UPDATEs and N *whole-cache* clears (one pair
per poll), so a burst of expiries scaled linearly with N on the write path.
The fix collapses that to bounded ``UPDATE ... RETURNING`` claims plus a
single clear; RETURNING reports exactly the ids this statement flipped, so
two workers sweeping the same due rows cannot both emit an event for one
poll.

The tests pin both the query shape (bounded, race-guarded) and the
observable behaviour (every due poll ends, a second sweep is a no-op, a
worker that loses the transition race emits nothing, and -- the regression
this file gains -- a second worker whose due-row snapshot predates the
first worker's sweep emits NOTHING for polls the first worker ended).
"""

import pytest
from unittest.mock import patch

from src.core.polls.manager.lifecycle import LifecycleMixin

pytestmark = [pytest.mark.polls, pytest.mark.unit]


class _ReturningCursor:
    """Cursor for an ``UPDATE ... RETURNING id`` against the stub table."""

    def __init__(self, ids):
        self._ids = list(ids)
        self.rowcount = len(self._ids)
        self.description = [("id",)]

    def fetchall(self):
        # Tuple rows, like a DB-API cursor without a row factory.
        return [(i,) for i in self._ids]

    def close(self):
        pass


class _Cursor:
    rowcount = 1


class _StubDB:
    """Minimal DB stub modelling ONE shared ``poll_polls`` table.

    ``ended`` maps poll id -> ended_at stamp (None while open) and is shared
    by every manager built on this stub, exactly like two API workers
    sweeping the same database. ``rows`` is the due-row snapshot a sweep's
    initial SELECT returned; it deliberately does NOT shrink when a sibling
    ends a poll, so a test can replay a worker whose snapshot predates the
    sibling's sweep -- the precise multi-worker race.
    """

    def __init__(self, rows, already_ended=()):
        self.rows = rows
        self.ended = {int(r["id"]): None for r in rows}
        for poll_id in already_ended:
            self.ended[int(poll_id)] = 999999
        self.calls = []

    def fetch_all(self, query, params):
        self.calls.append(("fetch_all", query, params))
        if "ended_at = ?" in query:
            stamp, ids = params[0], params[1:]
            return [{"id": i} for i in ids if self.ended.get(i) == stamp]
        return list(self.rows)

    def execute(self, query, params):
        self.calls.append(("execute", query, params))
        if "RETURNING" in query:
            stamp, ids = params[0], params[1:]
            won = []
            for poll_id in ids:
                if self.ended.get(poll_id) is None:
                    self.ended[poll_id] = stamp
                    won.append(poll_id)
            return _ReturningCursor(won)
        return _Cursor()

    def execute_many(self, query, params_list):
        self.calls.append(("execute_many", query, params_list))
        return _Cursor()


class _Messaging:
    def __init__(self):
        self.lookups = []

    def get_message(self, viewer_id, message_id):
        # The viewer is still the poll creator, so per-poll message access is
        # checked exactly as before -- batching the writes must not widen it.
        self.lookups.append((viewer_id, message_id))
        return type("Message", (), {"conversation_id": 42})()


def _sweep_manager(db, count):
    mgr = LifecycleMixin.__new__(LifecycleMixin)
    mgr._db = db
    mgr._messaging = _Messaging()
    mgr._get_timestamp = lambda: 1000
    invalidations = []
    mgr._invalidate_poll_read_cache = lambda: invalidations.append(1)
    rows = [{"id": i, "message_id": 1000 + i, "created_by": 7} for i in range(count)]
    return mgr, invalidations, rows


def _manager_on(db):
    mgr = LifecycleMixin.__new__(LifecycleMixin)
    mgr._db = db
    mgr._messaging = _Messaging()
    mgr._get_timestamp = lambda: 1000
    invalidations = []
    mgr._invalidate_poll_read_cache = lambda: invalidations.append(1)
    return mgr, invalidations


def test_expiry_sweep_batches_writes_and_clears_cache_once():
    """N due polls: one bounded UPDATE...RETURNING claim and one cache clear."""
    mgr, invalidations, rows = _sweep_manager(_StubDB([]), count=200)
    mgr._db.rows = rows
    mgr._db.ended = {int(r["id"]): None for r in rows}

    with patch("src.core.events.gateway_emit.emit_poll_update", lambda **kw: None):
        assert mgr.check_expired_polls() == 200

    writes = [c for c in mgr._db.calls if c[0] in ("execute", "execute_many")]
    assert len(writes) == 1, "write path must be one batch, not one UPDATE per poll"
    assert writes[0][0] == "execute", "claims must use execute()+RETURNING"
    # stamp + 200 ids on the single statement
    assert len(writes[0][2]) == 201
    assert "ended_at IS NULL" in writes[0][1], "write must be guarded against races"
    assert "RETURNING id" in writes[0][1], "the flipping statement must report its wins"
    assert len(invalidations) == 1
    assert len(mgr._messaging.lookups) == 200, "message authz lookups are per poll"


def test_expiry_sweep_emits_only_for_polls_it_actually_ended():
    """A worker that loses the transition race must not double-emit or miscount."""
    rows = [{"id": i, "message_id": 1000 + i, "created_by": 7} for i in range(200)]
    # Sibling already ended polls 100..199 in the shared table; this sweep's
    # snapshot still lists them as due.
    db = _StubDB(rows, already_ended=range(100, 200))
    mgr, invalidations = _manager_on(db)

    emitted = []
    with patch(
        "src.core.events.gateway_emit.emit_poll_update",
        lambda **kw: emitted.append(kw),
    ):
        assert mgr.check_expired_polls() == 100

    assert len(emitted) == 100
    assert all(0 <= event["poll_id"] < 100 for event in emitted)
    assert all(event["actor_id"] == 7 for event in emitted)
    assert len(invalidations) == 1


def test_two_workers_sweeping_same_due_rows_emit_once_total():
    """Two workers, one shared DB, identical due snapshots: exactly one emits.

    Both workers SELECT the same still-open polls. Worker A sweeps first and
    ends + emits for all of them. Worker B's snapshot predates A's sweep, so
    B's claim flips nothing (RETURNING is empty): B must count and emit
    ZERO. The old execute_many + still-open re-read let BOTH workers pass
    the re-read (rows A ended are no longer open for B either) and emit a
    duplicate POLL_UPDATE close for every poll.
    """
    rows = [{"id": i, "message_id": 1000 + i, "created_by": 7} for i in range(50)]
    db = _StubDB(list(rows))
    worker_a, _inv_a = _manager_on(db)
    worker_b, _inv_b = _manager_on(db)

    emitted_a, emitted_b = [], []
    with patch(
        "src.core.events.gateway_emit.emit_poll_update",
        lambda **kw: emitted_a.append(kw),
    ):
        assert worker_a.check_expired_polls() == 50
    # B still holds its pre-A due snapshot (stub rows unchanged on purpose).
    db.rows = list(rows)
    with patch(
        "src.core.events.gateway_emit.emit_poll_update",
        lambda **kw: emitted_b.append(kw),
    ):
        assert worker_b.check_expired_polls() == 0

    assert len(emitted_a) == 50
    assert emitted_b == [], "losing worker must not emit duplicate close events"
    assert all(stamp is not None for stamp in db.ended.values())


def test_expiry_sweep_chunk_bounds_are_respected():
    """Large sweeps stay bounded: no statement carries more than 400 ids."""
    rows = [{"id": i, "message_id": 1000 + i, "created_by": 7} for i in range(900)]
    db = _StubDB(rows)
    mgr, _invalidations = _manager_on(db)

    with patch("src.core.events.gateway_emit.emit_poll_update", lambda **kw: None):
        assert mgr.check_expired_polls() == 900

    writes = [c for c in db.calls if c[0] == "execute" and "RETURNING" in c[1]]
    assert len(writes) == 3
    for _kind, query, params in writes:
        # stamp + at most _SWEEP_BATCH_SIZE ids per statement
        assert len(params) - 1 <= 400
        assert "ended_at IS NULL" in query


def test_executemany_write_invalidates_query_result_cache(db):
    """A batched UPDATE must not leave a cached SELECT serving the old row.

    ``execute()`` clears the query-result cache for writes; ``execute_many()``
    used not to. The poll expiry sweep writes through execute(), so without
    this guard the very next sweep re-reads the pre-write "still open"
    snapshot and ends the same polls again.
    """
    poll_id = 991_002_003
    db.execute("DELETE FROM poll_polls WHERE id = ?", (poll_id,))
    db.execute(
        "INSERT INTO poll_polls (id, message_id, question, created_by, "
        "created_at, ends_at, ended_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
        (poll_id, 991_002_004, "cache probe", 7, 1000, 2000),
    )
    query = "SELECT ended_at FROM poll_polls WHERE id = ?"

    assert db.fetch_all(query, (poll_id,))[0]["ended_at"] is None
    db.execute_many(
        "UPDATE poll_polls SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
        [(3000, poll_id)],
    )
    assert db.fetch_all(query, (poll_id,))[0]["ended_at"] == 3000


def test_expiry_sweep_end_to_end(
    db, auth_manager, messaging_manager, poll_manager, monkeypatch
):
    """Functional guard: all due polls end and a second sweep does nothing."""
    import uuid
    from unittest.mock import patch
    from src.utils import encryption

    unique_id = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user1 = auth_manager.register(
            username=f"sweep_user1_{unique_id}",
            email=f"sweep_user1_{unique_id}@example.com",
            password="TestPass123!",
        )
        user2 = auth_manager.register(
            username=f"sweep_user2_{unique_id}",
            email=f"sweep_user2_{unique_id}@example.com",
            password="TestPass123!",
        )

    dm = messaging_manager.create_dm(user1.id, user2.id)
    polls = []
    for index in range(3):
        msg = messaging_manager.send_message(user1.id, dm.id, f"Sweep {index}")
        polls.append(
            poll_manager.create_poll(
                user_id=user1.id,
                message_id=msg.id,
                question=f"Expire {index}?",
                options=["Yes", "No"],
                duration_hours=1,
            )
        )

    real_now = poll_manager._get_timestamp()
    monkeypatch.setattr(
        poll_manager, "_get_timestamp", lambda: real_now + 2 * 3600 * 1000
    )

    assert poll_manager.check_expired_polls() == 3
    for poll in polls:
        row = db.fetch_one("SELECT ended_at FROM poll_polls WHERE id = ?", (poll.id,))
        assert row is not None and row["ended_at"] is not None
    assert poll_manager.check_expired_polls() == 0
