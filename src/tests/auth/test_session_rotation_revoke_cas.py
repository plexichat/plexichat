"""Session-id rotation must not resurrect a session revoked under it.

``rotate_session_id`` reads the target row, then revokes it and mints a
replacement. The read and the revoke are separate statements, so a concurrent
revocation (admin revoke, logout, logout_all, a 2FA replay family revoke) can
commit in between. The revoke was unconditional, so the rotation still minted a
brand-new live credential *after* the row was already revoked -- a lost update
that defeated the revocation. Two concurrent rotations of the same row had the
same shape: both read it live, both revoked, both minted a successor.

The tests force the interleaving deterministically: the rotation's SELECT
returns a stale (still-live) snapshot while the authoritative row is already
revoked / already rotated, exactly what a racing reader sees.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.utils import encryption

pytestmark = [pytest.mark.auth, pytest.mark.security]


def _register_and_login(auth, tag):
    username = f"rrc_{tag}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        login = auth.login(username, "TestPass123!")
    return user, login


def _stale_rotation_read(db, sid, stale_row):
    """Return a fetch_one replacement serving the pre-race rotation row."""
    real_fetch_one = db.fetch_one

    def stale_fetch(sql, params=None):
        normalized = " ".join(str(sql).split())
        if (
            "FROM auth_sessions WHERE id = ? AND user_id = ?" in normalized
            and params
            and params[0] == sid
        ):
            return dict(stale_row)
        return real_fetch_one(sql, params)

    return stale_fetch


def _sessions(db, user_id):
    return db.fetch_all(
        "SELECT id, revoked FROM auth_sessions WHERE user_id = ?", (user_id,)
    )


def test_rotation_losing_to_concurrent_revoke_mints_nothing(db, auth_manager):
    """A revoke committed between the rotation's read and write wins."""
    user, login = _register_and_login(auth_manager, "revoked_under")
    sid = login.session.id
    stale_row = dict(db.fetch_one("SELECT * FROM auth_sessions WHERE id = ?", (sid,)))
    assert stale_row and not stale_row["revoked"]

    # Concurrent revocation (admin/logout/logout_all) commits first.
    db.execute("UPDATE auth_sessions SET revoked = 1 WHERE id = ?", (sid,))

    with patch.object(
        db, "fetch_one", side_effect=_stale_rotation_read(db, sid, stale_row)
    ):
        with pytest.raises(TokenInvalidError):
            auth_manager.rotate_session_id(user.id, sid)

    rows = _sessions(db, user.id)
    assert len(rows) == 1, "rotation must not mint a session over a revoked one"
    assert rows[0]["id"] == sid
    assert int(rows[0]["revoked"]) == 1


def test_second_concurrent_rotation_fails_closed(db, auth_manager):
    """Two rotations of one row yield exactly one successor, not two."""
    user, login = _register_and_login(auth_manager, "double_rotate")
    sid = login.session.id
    stale_row = dict(db.fetch_one("SELECT * FROM auth_sessions WHERE id = ?", (sid,)))
    assert stale_row and not stale_row["revoked"]

    first = auth_manager.rotate_session_id(user.id, sid)
    assert first.id != sid

    # The second caller still holds the pre-rotation row snapshot.
    with patch.object(
        db, "fetch_one", side_effect=_stale_rotation_read(db, sid, stale_row)
    ):
        with pytest.raises(TokenInvalidError):
            auth_manager.rotate_session_id(user.id, sid)

    live = [r["id"] for r in _sessions(db, user.id) if not int(r["revoked"])]
    assert live == [first.id], "exactly one live successor may exist"


def test_rotation_drops_verify_namespace_once(db, auth_manager):
    """One rotation performs one whole-namespace verify drop, not two.

    ``rotate_session_id`` revokes the old session through ``revoke_session``,
    which invalidates ``token_verify:*`` right after its liveness-CAS write.
    The rotation used to invalidate the same namespace again immediately
    afterwards: a second SCAN+DEL over the shared keyspace that also evicted
    every other user's verdict warmed between the two drops, without adding
    any revocation coverage (the session was already dead and its token already
    evicted by the first drop). Count the namespace drops across one successful
    rotation and keep it at exactly one.
    """
    from src.core.auth.managers.session import lifecycle as lifecycle_mod
    from src.core.auth.managers.session import rotation as rotation_mod

    user, login = _register_and_login(auth_manager, "rotate_drop_once")
    old_sid = login.session.id
    drops = []

    def counting_invalidate(pattern):
        if pattern == "token_verify:*":
            drops.append(pattern)
        return 0

    with (
        patch.object(lifecycle_mod, "invalidate_pattern", counting_invalidate),
        # The fix removes rotation's own import/call, so create the attribute
        # when absent: the test counts drops whether they come from the
        # rotation module or from the revoke it delegates to.
        patch.object(
            rotation_mod, "invalidate_pattern", counting_invalidate, create=True
        ),
    ):
        rotated = auth_manager.rotate_session_id(user.id, old_sid)

    assert rotated.id != old_sid
    assert drops == ["token_verify:*"], (
        f"expected one verify-namespace drop per rotation, got {len(drops)}"
    )
