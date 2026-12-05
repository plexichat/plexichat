"""Untrusting a device must not reach a session owned by another account.

``untrust_device`` is an owner-scoped operation: the device row is updated
with ``user_id = ?``. The follow-up session revocation, however, matched only
on the device -- its owner predicate lived on the device row inside a
subquery, not on the session row. A stale/mis-bound session of account B that
still references account A's device was therefore revoked (and its gateway
socket closed) when A untrusted their own device.

``revoke_device`` already binds the equivalent write to the session owner.
This module pins the same binding on the untrust path.
"""

from unittest.mock import patch

from src.core.auth._lazy import _get_auth_manager
from src.utils import encryption


def _register_with_device(auth_manager, username: str, fingerprint: str):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        auth_manager.login(
            username, "TestPass123!", device_info={"fingerprint": fingerprint}
        )
    return user


def test_untrust_leaves_foreign_owner_session_live(db, auth_manager):
    """A session of user B referencing user A's device is out of scope."""
    alice = _register_with_device(
        auth_manager, "untrust_owner_alice", "untrust_alice_fp"
    )
    bob = _register_with_device(auth_manager, "untrust_owner_bob", "untrust_bob_fp")

    mgr = _get_auth_manager().get_instance()
    alice_device = next(
        d for d in mgr.get_devices(alice.id) if d.fingerprint == "untrust_alice_fp"
    )

    # Plant the inconsistent row directly: no public write path creates a
    # session whose user_id and device_id belong to different accounts, but
    # the untrust write must stay safe even if one exists.
    foreign_sid = mgr._generate_id()
    now = mgr._get_timestamp()
    mgr._db.execute(
        "INSERT INTO auth_sessions (id, user_id, token_hash, device_id, "
        "created_at, expires_at, last_activity) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            foreign_sid,
            bob.id,
            "foreign-untrust-session-hash",
            alice_device.id,
            now,
            now + 10**9,
            now,
        ),
    )

    assert mgr.untrust_device(alice.id, "untrust_alice_fp") is True

    row = mgr._db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE id = ?", (foreign_sid,)
    )
    assert row is not None
    assert row["revoked"] == 0, (
        "untrusting Alice's device also revoked Bob's session: session "
        "revocation is not bound to the device owner"
    )


def test_untrust_still_revokes_own_sessions(db, auth_manager):
    """The owner predicate must not weaken the legitimate untrust path."""
    alice = _register_with_device(auth_manager, "untrust_self_alice", "untrust_self_fp")
    mgr = _get_auth_manager().get_instance()
    device = next(
        d for d in mgr.get_devices(alice.id) if d.fingerprint == "untrust_self_fp"
    )

    assert mgr.untrust_device(alice.id, "untrust_self_fp") is True

    rows = mgr._db.fetch_all(
        "SELECT revoked FROM auth_sessions WHERE user_id = ? AND device_id = ?",
        (alice.id, device.id),
    )
    assert rows, "fixture should have created at least one session on the device"
    assert all(r["revoked"] == 1 for r in rows)
