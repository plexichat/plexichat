"""Two workers must never purge the same scheduled account concurrently.

Every API/worker node runs its own ``AccountReaper`` against the SAME
database. ``harvest`` used to SELECT due 'frozen' accounts and purge each one
with no cross-worker claim, so N nodes purged the same account at once:
duplicate PURGE_STARTED/PURGED audit rows, racing media/DSAR scrubs and double
deletes. The harvest now atomically leases each account before touching it
(bounded, stamped into ``auth_users.updated_at`` so no schema change is
needed). A dead owner's lease lapses and the account becomes reclaimable, so
a crash never loses a scheduled deletion.

These tests use the real DB fixture and two reaper instances sharing it;
assertions are scalar/attribute only.

Run with: pytest src/tests/auth/test_reaper_multi_worker_claim.py -q -n 0
"""

import time
import uuid

from src.core.auth.deletion_log import DeletionLog
from src.core.auth.reaper import AccountReaper


def _freeze(auth_manager, label):
    unique = uuid.uuid4().hex[:8]
    user = auth_manager.register(
        username=f"{label}_{unique}",
        email=f"{label}_{unique}@test.local",
        password="TestPass123!",
    )
    assert auth_manager.schedule_account_deletion(user.id, "TestPass123!") is True
    return user


def _make_due(db, user):
    db.execute(
        "UPDATE auth_users SET deletion_at = ? WHERE id = ?",
        (int(time.time() * 1000) - 1000, user.id),
    )


def _reaper(db, auth_manager, tmp_path):
    reaper = AccountReaper(db, auth_manager)
    reaper._log = DeletionLog(file_path=str(tmp_path / "deletion_log.jsonl"))
    return reaper


class TestReaperMultiWorkerClaim:
    def test_sibling_worker_cannot_purge_a_claimed_account(
        self, db, auth_manager, tmp_path
    ):
        user = _freeze(auth_manager, "reaclaim")
        _make_due(db, user)

        worker_a = _reaper(db, auth_manager, tmp_path)
        worker_b = _reaper(db, auth_manager, tmp_path)
        calls = []

        def _purge_a(user_id, username):
            calls.append(("a", user_id))
            # Worker B runs a full harvest while A still owns the claim.
            worker_b.purge_user = lambda uid, name: calls.append(("b", uid))
            worker_b.harvest()

        worker_a.purge_user = _purge_a
        worker_a.harvest()

        # Without the claim both workers purged the same account.
        assert calls == [("a", user.id)]

    def test_claim_is_exclusive_until_its_lease_lapses(
        self, db, auth_manager, tmp_path
    ):
        user = _freeze(auth_manager, "realease")
        _make_due(db, user)
        worker_a = _reaper(db, auth_manager, tmp_path)
        worker_b = _reaper(db, auth_manager, tmp_path)
        now = int(time.time() * 1000)

        stamp = worker_a._claim_for_purge(user.id, now)
        assert stamp is not None
        # Same instant, and still inside the lease: B must lose.
        assert worker_b._claim_for_purge(user.id, now) is None
        assert worker_b._claim_for_purge(user.id, stamp - 1) is None
        # The owner died: after the lease B may reclaim and retry.
        assert worker_b._claim_for_purge(user.id, stamp + 1) is not None

    def test_failed_purge_releases_the_claim_for_the_next_cycle(
        self, db, auth_manager, tmp_path
    ):
        user = _freeze(auth_manager, "reafail")
        _make_due(db, user)
        worker_a = _reaper(db, auth_manager, tmp_path)
        worker_b = _reaper(db, auth_manager, tmp_path)

        def _fail(user_id, username):
            raise RuntimeError("synthetic purge failure")

        worker_a.purge_user = _fail
        worker_a.harvest()

        # A still owns no lease afterwards, so the retry is not delayed.
        assert worker_b._claim_for_purge(user.id, int(time.time() * 1000)) is not None
