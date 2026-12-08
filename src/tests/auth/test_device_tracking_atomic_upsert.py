"""Device registration must be an atomic claim, not SELECT-then-INSERT.

``auth_devices`` is ``UNIQUE(user_id, fingerprint)`` and shared by every
worker. ``_track_device`` used to read the row and, on a miss, INSERT
unconditionally: two workers logging in from the same device could both miss
the read and both INSERT, so the loser raised a UNIQUE violation (a 500 on
login, or an aborted transaction on PostgreSQL) even though the device row it
needed already existed. The row is now claimed with insert-or-ignore (the same
primitive ``_track_ip`` uses for ``auth_known_ips``) and the winner is resolved
from the authoritative row, so both workers return the SAME device id that
device trust, session TTLs and revocations are keyed by.

The stale read is forced explicitly (no threads, no sleeps): the test replays
the exact interleaving where a sibling worker read "no row" just before our
INSERT committed.
"""

from unittest.mock import patch

import pytest

from src.core.auth._lazy import _get_auth_manager

pytestmark = [pytest.mark.auth, pytest.mark.security]

_DEVICE_SELECT = "SELECT id FROM auth_devices WHERE user_id = ? AND fingerprint = ?"


def _mgr():
    return _get_auth_manager().get_instance()


def _register(auth_manager, username):
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )


def test_stale_sibling_read_cannot_duplicate_or_fail_device_registration(
    db, auth_manager
):
    """A device seen concurrently by two workers resolves to one shared id."""
    user = _register(auth_manager, "device_upsert_race")
    fingerprint = f"device_upsert_race_{user.id}"
    info = {"fingerprint": fingerprint, "name": "Phone", "type": "mobile"}

    first_id = _mgr()._track_device(user.id, info)
    assert first_id

    real_fetch_one = db.fetch_one
    stale_reads = {"remaining": 1}

    def stale_once(sql, params=None):
        # Simulate the sibling worker's read landing before our INSERT.
        if sql == _DEVICE_SELECT and stale_reads["remaining"]:
            stale_reads["remaining"] -= 1
            return None
        return real_fetch_one(sql, params)

    with patch.object(db, "fetch_one", side_effect=stale_once):
        second_id = _mgr()._track_device(user.id, info)

    assert second_id == first_id, (
        "both workers must resolve the winning device row's id; "
        f"got {second_id!r} after {first_id!r}"
    )
    rows = db.fetch_all(
        "SELECT id, name, last_seen_at FROM auth_devices "
        "WHERE user_id = ? AND fingerprint = ?",
        (user.id, fingerprint),
    )
    assert len(rows) == 1, f"expected one device row, got {len(rows)}"
    # The loser must not overwrite the winner's metadata with its own copy.
    assert rows[0]["name"] == "Phone"


def test_new_device_is_still_created_and_listed(db, auth_manager):
    """The atomic claim keeps the ordinary first-login path working."""
    user = _register(auth_manager, "device_upsert_new")
    fingerprint = f"device_upsert_new_{user.id}"

    device_id = _mgr()._track_device(
        user.id, {"fingerprint": fingerprint, "name": "Laptop", "type": "desktop"}
    )
    assert device_id

    row = db.fetch_one(
        "SELECT id, trusted FROM auth_devices WHERE user_id = ? AND fingerprint = ?",
        (user.id, fingerprint),
    )
    assert row is not None and int(row["id"]) == int(device_id)
    assert not row["trusted"]
