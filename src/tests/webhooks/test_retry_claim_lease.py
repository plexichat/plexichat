"""Cross-worker claim lease for the webhook retry queue.

A claimed retry must carry a bounded visibility lease and an owner token. A
crashed/slow worker's lease is reclaimable once it expires, but a late ack
from the original owner must NOT resolve a row another worker now owns.
This stub drives the queue with an in-process DB double and a manual clock:
no Valkey and no sleeps.
"""

import pytest

from src.core.webhooks.retry import WebhookRetryQueue

pytestmark = pytest.mark.unit


class _Result:
    def __init__(self, rowcount=0):
        self.rowcount = rowcount


class _Cursor:
    description = None

    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows

    def close(self):
        pass


class _LeaseDB:
    """Minimal DB double implementing just the queue's claim/ack statements."""

    def __init__(self, now=1_000_000):
        self.now_ms = now
        self.rows = {}
        self._next = 1

    def enqueue(self):
        rid = self._next
        self._next += 1
        self.rows[rid] = {
            "id": rid,
            "status": "pending",
            "attempt_count": 0,
            "max_attempts": 5,
            "next_retry_at": self.now_ms,
            "updated_at": self.now_ms,
            "claimed_by": None,
            "lease_expires_at": None,
            "payload": None,
            "metadata": None,
            "response_status": None,
            "delivered_at": None,
            "last_error": None,
        }
        return rid

    def execute(self, sql, params=()):
        text = " ".join(sql.split()).lower()
        if text.startswith("alter table"):
            return _Result()
        if "set status = 'delivering'" in text:
            now, owner, lease_until, due, reclaim_at, limit, guard_at = params
            eligible = [
                r
                for r in self.rows.values()
                if (
                    r["status"] in ("pending", "retrying") and r["next_retry_at"] <= due
                )
                or (
                    r["status"] == "delivering"
                    and r["lease_expires_at"] is not None
                    and r["lease_expires_at"] <= reclaim_at
                )
            ]
            eligible.sort(key=lambda r: (r["next_retry_at"], r["id"]))
            picked = eligible[:limit]
            for r in picked:
                r.update(
                    status="delivering",
                    claimed_by=owner,
                    lease_expires_at=lease_until,
                    updated_at=now,
                )
            return _Cursor([dict(r) for r in picked])
        if "set status = 'delivered'" in text:
            response_status, now, updated, rid, owner = params
            row = self.rows.get(rid)
            if row and (row["claimed_by"] is None or row["claimed_by"] == owner):
                row.update(
                    status="delivered",
                    response_status=response_status,
                    delivered_at=now,
                    updated_at=updated,
                    claimed_by=None,
                    lease_expires_at=None,
                )
                return _Result(1)
            return _Result(0)
        return _Result()


def _queue(db):
    q = WebhookRetryQueue(db)
    q._get_timestamp = lambda: db.now_ms
    return q


def test_claim_is_bounded_and_owner_tagged():
    db = _LeaseDB()
    worker = _queue(db)
    db.enqueue()

    claimed = worker.get_pending_retries()
    assert len(claimed) == 1
    assert claimed[0]["status"] == "delivering"
    assert claimed[0]["claimed_by"] == worker._owner_id
    assert claimed[0]["lease_expires_at"] - db.now_ms == worker.CLAIM_LEASE_MS


def test_live_lease_blocks_sibling_until_expiry():
    db = _LeaseDB()
    first, sibling = _queue(db), _queue(db)
    db.enqueue()

    assert len(first.get_pending_retries()) == 1
    assert sibling.get_pending_retries() == []

    db.now_ms += first.CLAIM_LEASE_MS + 1
    reclaimed = sibling.get_pending_retries()
    assert len(reclaimed) == 1
    assert reclaimed[0]["claimed_by"] == sibling._owner_id


def test_stale_owner_ack_cannot_lose_reclaimed_job():
    db = _LeaseDB()
    first, sibling = _queue(db), _queue(db)
    rid = db.enqueue()

    first.get_pending_retries()
    db.now_ms += first.CLAIM_LEASE_MS + 1
    sibling.get_pending_retries()

    # The original worker finishes late. Its ack is owner-guarded: it must
    # not resolve a row the sibling now owns (at-least-once delivery).
    assert first.mark_success(rid, 200) is False
    assert db.rows[rid]["status"] == "delivering"
    assert db.rows[rid]["claimed_by"] == sibling._owner_id

    # The rightful owner can still ack it.
    assert sibling.mark_success(rid, 200) is True
    assert db.rows[rid]["status"] == "delivered"

class _SchemaDB(_LeaseDB):
    """DB double for a database whose schema already has the claim columns."""

    def __init__(self, now=1_000_000):
        super().__init__(now=now)
        self.alter_statements = []

    def column_exists(self, table, column):
        assert table == "webhook_retry_queue"
        return column in ("claimed_by", "lease_expires_at")

    def execute(self, sql, params=()):
        if " ".join(sql.split()).lower().startswith("alter table"):
            self.alter_statements.append(" ".join(sql.split()))
            return _Result()
        return super().execute(sql, params)


def test_existing_claim_columns_are_not_added_twice():
    """No duplicate-column DDL when the fresh schema already has the columns.

    The claim path used to issue both ALTERs on every startup; each failed
    with ``duplicate column name`` and was logged at ERROR by the database
    layer even though the exception was swallowed. Probing first keeps that
    query from running at all while the single atomic claim still works.
    """
    db = _SchemaDB()
    worker = _queue(db)
    db.enqueue()

    claimed = worker.get_pending_retries()

    assert db.alter_statements == []
    assert len(claimed) == 1
    assert claimed[0]["claimed_by"] == worker._owner_id


def test_missing_claim_columns_are_added_once():
    """Old databases still self-heal, and the schema probe is done only once."""
    db = _LeaseDB()
    altered = []
    original_execute = db.execute

    def execute(sql, params=()):
        if " ".join(sql.split()).lower().startswith("alter table"):
            altered.append(" ".join(sql.split()))
        return original_execute(sql, params)

    db.execute = execute
    worker = _queue(db)
    db.enqueue()

    worker.get_pending_retries()
    assert len(altered) == 2
    worker.get_pending_retries()
    assert len(altered) == 2

