"""Refresh rotation must be an atomic CAS on the shared session token hash.

``refresh_replay_guard`` is a process-local ``BoundedReplayGuard``: every worker
has its OWN in-memory LRU, so two workers refreshing the SAME still-current
bearer both pass ``contains()`` and ``consume()``. The replay guard therefore
cannot serialize rotation across workers -- the only shared state is
``auth_sessions.token_hash``. The rotation write must be conditional on the
hash the caller just validated. Without that CAS both workers mint a different
new credential (a lost update) and whichever wrote first is silently
invalidated, so two clients walk away believing they hold a live session.

The test drives two "workers" against the real shared DB: worker B holds a
snapshot read before worker A's rotation and its own fresh guard, exactly the
interleaving that breaks an unconditional UPDATE.
"""

from unittest.mock import patch
import uuid

import pytest

from src.core.auth import tokens
from src.core.auth.managers.session import lifecycle as lifecycle_mod
from src.core.auth.replay import BoundedReplayGuard
from src.utils import encryption

pytestmark = [pytest.mark.auth, pytest.mark.security]


def _fresh_guard():
    return BoundedReplayGuard(max_entries=64, ttl_seconds=60)


def _register(auth, tag):
    username = f"cas_rotate_{tag}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )


def _login(auth, username):
    with patch.object(encryption, "verify_password", return_value=True):
        return auth.login(username, "TestPass123!")


def test_two_workers_cannot_both_rotate_same_refresh_token(db, auth_manager, pii_gen):
    user = _register(auth_manager, "two_workers")
    login = _login(auth_manager, user.username)
    old_token = login.token
    sid = int(old_token.split(".", 1)[0])

    # Snapshot the live row as worker B sees it BEFORE worker A rotates.
    stale_row = dict(db.fetch_one("SELECT * FROM auth_sessions WHERE id = ?", (sid,)))
    assert stale_row and stale_row["token_hash"] == tokens.hash_token(
        old_token.split(".", 1)[1]
    )

    # Worker A has its own process-local guard and rotates the current token.
    with patch.object(lifecycle_mod, "refresh_replay_guard", _fresh_guard()):
        a_token = auth_manager.refresh_session(old_token)
    assert isinstance(a_token, str) and a_token != old_token

    # Worker B has a DIFFERENT process-local guard (fresh) and a stale row
    # snapshot. Both guards see the old key as unclaimed; only a DB-level CAS
    # can stop B from rotating a token A already rotated away.
    real_fetch_one = db.fetch_one

    def stale_fetch(sql, params=None):
        if "FROM auth_sessions WHERE id = ?" in sql and params and params[0] == sid:
            return dict(stale_row)
        return real_fetch_one(sql, params)

    with (
        patch.object(lifecycle_mod, "refresh_replay_guard", _fresh_guard()),
        patch.object(db, "fetch_one", side_effect=stale_fetch),
    ):
        b_token = auth_manager.refresh_session(old_token)

    # B must not hand out a second usable credential; the session is revoked
    # as a replay and the DB still holds only worker A's token hash.
    assert b_token is None
    row = db.fetch_one(
        "SELECT revoked, token_hash FROM auth_sessions WHERE id = ?", (sid,)
    )
    assert row is not None
    assert int(row["revoked"]) == 1
    assert row["token_hash"] == tokens.hash_token(a_token.split(".", 1)[1])
