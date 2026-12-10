"""Cross-node push delivery claims: two workers, one shared database.

The notification push path de-duplicated only in-process (the bounded
background dispatcher's ``_pending_keys`` and the per-call user dedupe). A
second node has its own dispatcher and its own set, so a replayed fan-out
event made every node send the same device push. The shared database claim is
the single-winner authority, with a bounded lease for crashed workers.
"""

import pytest

from src.core.push.delivery_claims import (
    PUSH_DELIVERY_CLAIM_TTL_MS,
    PushDeliveryClaimStore,
    push_delivery_key,
)
from src.core.push.manager.delivery import DeliveryMixin

pytestmark = pytest.mark.unit


class SharedDB:
    """Shared DB stub: PK insert-or-ignore plus the claim row operations."""

    def __init__(self):
        self.rows = {}
        self.now_ms = 1_000_000

    def execute(self, sql, params=()):
        text = " ".join(sql.split()).lower()
        if text.startswith(("create table", "create index")):
            return None
        if text.startswith("delete from push_delivery_claims where delivery_key"):
            key, cutoff = params
            row = self.rows.get(key)
            if row and row["delivered_at"] is None and row["expires_at"] <= cutoff:
                del self.rows[key]
            return None
        if text.startswith("delete from push_delivery_claims where expires_at"):
            cutoff = params[0]
            for key in [k for k, v in self.rows.items() if v["expires_at"] <= cutoff]:
                del self.rows[key]
            return None
        if text.startswith("update push_delivery_claims set delivered_at"):
            now, expires, key, claimed_at = params
            row = self.rows.get(key)
            if (
                row is not None
                and row["claimed_at"] == claimed_at
                and row["delivered_at"] is None
            ):
                row["delivered_at"] = now
                row["expires_at"] = expires
            return None
        # push_tokens bookkeeping (last_used_at / invalid-token cleanup).
        return None

    def insert_or_ignore(self, table, columns, values):
        assert table == "push_delivery_claims"
        key, claimed_at, expires_at = values
        if key in self.rows:
            return False
        self.rows[key] = {
            "delivery_key": key,
            "claimed_at": claimed_at,
            "expires_at": expires_at,
            "delivered_at": None,
        }
        return True


class Worker(DeliveryMixin):
    """One push-delivery service instance; siblings share its DB stub."""

    def __init__(self, db, sent):
        self._db = db
        self._notifications = None
        self._sent = sent
        self._delivery_claim_store = PushDeliveryClaimStore(
            db, now_fn=lambda: db.now_ms
        )

    def get_user_tokens(self, user_id, platform=None):
        return [{"token": f"u{user_id}-d0", "platform": "android"}]

    def _send_to_platform(
        self, token_record, title, body, data, badge, sound, priority
    ):
        self._sent.append(token_record["token"])
        return True

    def _get_timestamp(self):
        return self._db.now_ms

    @staticmethod
    def _token_blind_index(token):
        return f"idx:{token}"


def _data(nid):
    return {"notification_id": str(nid)}


def test_two_workers_sharing_db_deliver_notification_once():
    """A replayed delivery event must reach the device on only one worker."""
    db = SharedDB()
    sent = []
    node_a, node_b = Worker(db, sent), Worker(db, sent)

    assert node_a.send_push(7, "t", "b", _data(9001)) == 1
    assert node_b.send_push(7, "t", "b", _data(9001)) == 0
    assert len(sent) == 1
    assert sent == ["u7-d0"]
    assert len(db.rows) == 1


def test_bounded_reclaim_after_stale_lease():
    """A crashed worker's undelivered lease is reclaimable, without sleeps."""
    db = SharedDB()
    sent = []
    node_a, node_b = Worker(db, sent), Worker(db, sent)
    # First worker claims but its transport fails (simulated crash): no device
    # send, so ``mark_delivered`` is never called.
    node_a._send_to_platform = lambda *args, **kwargs: None
    assert node_a.send_push(7, "t", "b", _data(9002)) == 0
    # The lease is still live: the sibling must not send yet.
    assert node_b.send_push(7, "t", "b", _data(9002)) == 0
    assert len(sent) == 0

    # Bounded reclaim: advance the shared clock past the lease, not wall time.
    db.now_ms += PUSH_DELIVERY_CLAIM_TTL_MS + 1
    assert node_b.send_push(7, "t", "b", _data(9002)) == 1
    assert len(sent) == 1


def test_delivered_claim_is_not_reclaimed_by_later_replay():
    db = SharedDB()
    sent = []
    node_a, node_b = Worker(db, sent), Worker(db, sent)
    assert node_a.send_push(7, "t", "b", _data(9003)) == 1

    db.now_ms += PUSH_DELIVERY_CLAIM_TTL_MS + 1
    assert node_b.send_push(7, "t", "b", _data(9003)) == 0
    assert len(sent) == 1


def test_stale_worker_cannot_finalize_a_reclaimed_lease():
    """A sender that outlived its lease must not mark the successor delivered.

    Otherwise a reclaimer that crashes before sending leaves a claim that is
    already marked delivered: every retry is suppressed for the retention
    window and the notification is lost for good.
    """
    db = SharedDB()
    sent = []
    stale = Worker(db, sent)
    reclaimer = Worker(db, sent)
    # The reclaimer wins the expired lease but its transport fails (crash):
    # it never finalizes the claim itself.
    reclaimer._send_to_platform = lambda *args, **kwargs: None

    def slow_send(*args, **kwargs):
        # The stale worker's send outlives its own lease...
        db.now_ms += PUSH_DELIVERY_CLAIM_TTL_MS + 1
        assert reclaimer.send_push(7, "t", "b", _data(9101)) == 0
        return True

    stale._send_to_platform = slow_send
    assert stale.send_push(7, "t", "b", _data(9101)) == 1

    # ...and its late finalize must be a no-op: the reclaimer's undelivered
    # lease stays reclaimable instead of being suppressed permanently.
    row = db.rows["push:7:9101"]
    assert row["delivered_at"] is None


def test_owner_can_finalize_its_own_expired_but_unreclaimed_lease():
    """The ownership check must not throw away a still-valid dedupe record.

    When no other worker reclaimed the key, a slow sender's late finalize is
    the only delivery record -- dropping it would let a replay duplicate the
    push.
    """
    db = SharedDB()
    sent = []
    node = Worker(db, sent)

    def slow_send(*args, **kwargs):
        db.now_ms += PUSH_DELIVERY_CLAIM_TTL_MS + 1
        return True

    node._send_to_platform = slow_send
    assert node.send_push(7, "t", "b", _data(9102)) == 1
    assert db.rows["push:7:9102"]["delivered_at"] is not None


def test_pushes_without_idempotency_key_are_never_deduped():
    db = SharedDB()
    sent = []
    node_a, node_b = Worker(db, sent), Worker(db, sent)

    assert node_a.send_push(7, "t", "b") == 1
    assert node_b.send_push(7, "t", "b") == 1
    assert len(sent) == 2
    assert db.rows == {}


def test_claim_key_is_user_and_notification_scoped():
    assert push_delivery_key(7, {"notification_id": "42"}) == "push:7:42"
    assert push_delivery_key(8, {"notification_id": "42"}) == "push:8:42"
    assert push_delivery_key(7, {}) is None
    assert push_delivery_key(7, None) is None


def test_claim_key_escapes_delimiter_and_glob_without_changing_numeric_ids():
    """A forged value must not collide with a different argument tuple."""
    # Numeric ids and ordinary ASCII keep the legacy claim-key shape.
    assert push_delivery_key(7, {"notification_id": "42"}) == "push:7:42"
    assert push_delivery_key(8, {"notification_id": "42"}) == "push:8:42"

    # Before escaping, ("7:8", "42") and (7, "8:42") both produced
    # "push:7:8:42": one caller could claim/another caller's delivery.
    forged_user = push_delivery_key("7:8", {"notification_id": "42"})
    forged_notification = push_delivery_key(7, {"notification_id": "8:42"})
    assert forged_user != forged_notification
    assert forged_user == "push:7%3A8:42"
    assert forged_notification == "push:7:8%3A42"

    # Glob metacharacters and control characters are inert.
    assert push_delivery_key(7, {"notification_id": "*?[x]\x00\n"}) == (
        "push:7:%2A%3F%5Bx%5D%00%0A"
    )

    # Overlong values are hash-bounded and distinct.
    long_user = "u" * 200
    bounded = push_delivery_key(long_user, {"notification_id": "42"})
    assert len(bounded) <= len("push:") + 128 + len(":42")
    assert "~" in bounded
    assert bounded != push_delivery_key(long_user + "x", {"notification_id": "42"})
