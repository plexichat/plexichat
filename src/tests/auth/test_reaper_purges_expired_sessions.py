"""Regression: the reaper must erase auth-session rows that can no longer authenticate.

``auth_sessions`` gains a row per login. Logout, device/bulk revocation and the
per-user session cap only set ``revoked = 1`` -- nothing ever deletes the rows,
so expired and revoked sessions (with their encrypted IP and User-Agent)
accumulate for the life of the deployment. Every consumer already rejects both
states, so the rows are dead weight and a data-retention liability.

The sweep keeps a grace window: a row is erased only once ``expires_at`` is
older than the retention period, so a revocation in flight (which reads its
ids back to close cross-worker sockets) still sees its rows. Work is bounded
per harvest cycle so a first run over a large backlog cannot stall the reaper.
"""

import time

import pytest

from src.core.auth.deletion_log import DeletionLog
from src.core.auth.reaper import AccountReaper

pytestmark = pytest.mark.auth

_DAY_MS = 24 * 60 * 60 * 1000


def _register(auth_manager, label="sessclean"):
    import uuid

    unique = uuid.uuid4().hex[:8]
    return auth_manager.register(
        username=f"{label}_{unique}",
        email=f"{label}_{unique}@test.local",
        password="TestPass123!",
    )


def _reaper(db, auth_manager, tmp_path):
    reaper = AccountReaper(db, auth_manager)
    reaper._log = DeletionLog(file_path=str(tmp_path / "deletion_log.jsonl"))
    return reaper


def _insert_session(db, user_id, session_id, *, expires_at, revoked=0, last_activity=None):
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            session_id,
            int(user_id),
            f"hash-{session_id}",
            now,
            int(expires_at),
            int(last_activity if last_activity is not None else now),
            int(revoked),
        ),
    )


def test_harvest_erases_long_expired_sessions_and_keeps_recent_ones(
    db, auth_manager, tmp_path
):
    user = _register(auth_manager)
    now = int(time.time() * 1000)

    # Older than the retention window: dead for good.
    _insert_session(db, user.id, 9_000_000_001, expires_at=now - 30 * _DAY_MS)
    # Expired only moments ago: still inside the grace window.
    _insert_session(db, user.id, 9_000_000_002, expires_at=now - 1000)
    # A live session must never be touched.
    _insert_session(db, user.id, 9_000_000_003, expires_at=now + _DAY_MS)
    # Revoked but not yet expired: keeps its row until expiry passes.
    _insert_session(
        db, user.id, 9_000_000_004, expires_at=now + _DAY_MS, revoked=1
    )

    _reaper(db, auth_manager, tmp_path).harvest()

    remaining = {
        row["id"]
        for row in db.fetch_all(
            "SELECT id FROM auth_sessions WHERE user_id = ?", (int(user.id),)
        )
    }
    assert 9_000_000_001 not in remaining
    assert remaining == {9_000_000_002, 9_000_000_003, 9_000_000_004}


def test_cleanup_is_bounded_per_cycle(db, auth_manager, tmp_path, monkeypatch):
    import src.core.auth.reaper as reaper_module

    user = _register(auth_manager, "sessbound")
    now = int(time.time() * 1000)
    for index in range(5):
        _insert_session(
            db, user.id, 9_000_000_100 + index, expires_at=now - 30 * _DAY_MS
        )

    monkeypatch.setattr(reaper_module, "_SESSION_CLEANUP_BATCH", 2)
    monkeypatch.setattr(reaper_module, "_SESSION_CLEANUP_MAX_BATCHES", 2)

    reaper = _reaper(db, auth_manager, tmp_path)
    reaper.harvest()
    left = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ?", (int(user.id),)
    )["c"]
    # Two batches of two: one row is deliberately left for the next cycle.
    assert left == 1

    reaper.harvest()
    left = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ?", (int(user.id),)
    )["c"]
    assert left == 0
