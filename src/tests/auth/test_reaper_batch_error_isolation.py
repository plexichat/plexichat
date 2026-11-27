"""Regression: one account's purge failure must not abort the reaper batch.

``AccountReaper.harvest`` called ``purge_user`` for each frozen account with
no per-account isolation: a raised exception aborted the whole cycle and
starved every scheduled deletion behind it (a DoS on GDPR erasure), with no
tamper-evident audit entry identifying the account that failed. Each account
is now isolated, audited with a fixed reason ``PURGE_FAILED`` event, and the
batch continues.
"""

import json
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


def _entries(path):
    return [
        json.loads(line) for line in path.read_text().splitlines() if line.strip()
    ]


def test_one_failing_account_does_not_abort_batch_and_is_audited(
    db, auth_manager, tmp_path
):
    users = [_freeze(auth_manager, f"reabatchiso{i}") for i in range(3)]
    now_ms = int(time.time() * 1000)
    for user in users:
        db.execute(
            "UPDATE auth_users SET deletion_at = ? WHERE id = ?",
            (now_ms - 1000, user.id),
        )

    reaper = AccountReaper(db, auth_manager)
    log_path = tmp_path / "deletion_log.jsonl"
    reaper._log = DeletionLog(file_path=str(log_path))
    purged = []

    def _purge(user_id, username):
        purged.append(user_id)
        if user_id == users[0].id:
            raise RuntimeError("synthetic purge failure")

    reaper.purge_user = _purge
    reaper.harvest()

    # The failure must not abort the batch: the other two accounts are
    # still attempted in the same cycle.
    assert purged == [u.id for u in users]

    failed = [
        e
        for e in _entries(log_path)
        if e.get("action") == "PURGE_FAILED" and e.get("user_id") == users[0].id
    ]
    assert len(failed) == 1
    assert failed[0]["metadata"]["reason"] == "harvest_purge_exception"
