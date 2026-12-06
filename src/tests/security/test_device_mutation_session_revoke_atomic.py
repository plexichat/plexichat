"""Device state changes must retire their sessions atomically.

SQLite runs with ``isolation_level=None``: every ``execute()`` commits on its
own. ``revoke_device`` used to DELETE the device row and then revoke its
sessions in a separate autocommit write; ``untrust_device`` used to clear the
trust flag and then revoke the 2FA-skip sessions in a separate autocommit
write. A failure or crash between the two left a half-transition: the device
was gone (or no longer trusted) while its bearer sessions stayed live, so the
remediation of a lost/stolen device did not actually kick the attacker out.
These tests inject a failure on the session-revocation write and require the
credential-state write to roll back with it.
"""

import uuid
from typing import Any, Dict
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

REVOKE_SQL = "UPDATE auth_sessions SET revoked = 1 WHERE device_id = ? AND user_id = ?"
# The owner-bound untrust write is
# ``UPDATE auth_sessions SET revoked = 1 WHERE user_id = ? AND device_id IN ...``.
# Match that exact prefix so the injection only arms on the write under test.
UNTRUST_SQL = "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ? AND device_id IN"


class _InjectedFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on the session-revocation write."""


def _norm(sql: Any) -> str:
    return " ".join(str(sql).split())


def _register_with_device(auth, label: str, fingerprint: str):
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        auth.login(
            username,
            "TestPass123!",
            device_info={"fingerprint": fingerprint},
        )
    return user


def _device_and_session(db, user_id: int, fingerprint: str):
    row = db.fetch_one(
        "SELECT id FROM auth_devices WHERE user_id = ? AND fingerprint = ?",
        (user_id, fingerprint),
    )
    assert row is not None, "fixture did not create the device"
    device_id = int(row["id"])
    sess = db.fetch_one(
        "SELECT id FROM auth_sessions WHERE user_id = ? AND device_id = ? AND revoked = 0",
        (user_id, device_id),
    )
    assert sess is not None, "fixture did not create a live session on the device"
    return device_id, int(sess["id"])


def _inject_on(db: Any, marker: str) -> Dict[str, Any]:
    real_execute = db.execute
    state: Dict[str, Any] = {"armed": True, "fired": []}

    def execute(sql, params=(), **kwargs):
        if state["armed"] and marker in _norm(sql):
            state["fired"].append(_norm(sql))
            raise _InjectedFailure("injected failure on session revoke")
        return real_execute(sql, params, **kwargs)

    return state, execute


# ---------------------------------------------------------------------------
# revoke_device
# ---------------------------------------------------------------------------


def test_revoke_session_failure_rolls_back_device_delete(db, auth_manager, monkeypatch):
    fp = f"atomic_revoke_{uuid.uuid4().hex[:8]}"
    user = _register_with_device(auth_manager, "atom_revoke", fp)
    device_id, sid = _device_and_session(db, user.id, fp)

    state, execute = _inject_on(db, REVOKE_SQL)
    monkeypatch.setattr(db, "execute", execute)
    try:
        with pytest.raises(_InjectedFailure):
            auth_manager.revoke_device(user.id, device_id)
    finally:
        state["armed"] = False
    assert state["fired"], "injection point was never reached"

    # Everything rolled back: the device is still present and the session the
    # attacker holds is still live. The old autocommit code left the device
    # deleted while the session write never committed.
    assert (
        db.fetch_one("SELECT id FROM auth_devices WHERE id = ?", (device_id,))
        is not None
    )
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))[
                "revoked"
            ]
        )
        == 0
    )


def test_revoke_success_commits_delete_and_sessions(db, auth_manager):
    fp = f"atomic_revoke_ok_{uuid.uuid4().hex[:8]}"
    user = _register_with_device(auth_manager, "atom_revoke_ok", fp)
    device_id, sid = _device_and_session(db, user.id, fp)

    assert auth_manager.revoke_device(user.id, device_id) is True
    assert (
        db.fetch_one("SELECT id FROM auth_devices WHERE id = ?", (device_id,)) is None
    )
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))[
                "revoked"
            ]
        )
        == 1
    )


# ---------------------------------------------------------------------------
# untrust_device
# ---------------------------------------------------------------------------


def test_untrust_session_failure_rolls_back_trust(db, auth_manager, monkeypatch):
    fp = f"atomic_untrust_{uuid.uuid4().hex[:8]}"
    user = _register_with_device(auth_manager, "atom_untrust", fp)
    _, sid = _device_and_session(db, user.id, fp)
    assert auth_manager.trust_device(user.id, fp) is True
    assert auth_manager.is_trusted_device(user.id, fp) is True

    state, execute = _inject_on(db, UNTRUST_SQL)
    monkeypatch.setattr(db, "execute", execute)
    try:
        with pytest.raises(_InjectedFailure):
            auth_manager.untrust_device(user.id, fp)
    finally:
        state["armed"] = False
    assert state["fired"], "injection point was never reached"

    # Trust is still in place and the 2FA-skip session is still live. The old
    # autocommit code cleared the flag while the session write never committed.
    assert auth_manager.is_trusted_device(user.id, fp) is True
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))[
                "revoked"
            ]
        )
        == 0
    )


def test_untrust_success_commits_trust_and_sessions(db, auth_manager):
    fp = f"atomic_untrust_ok_{uuid.uuid4().hex[:8]}"
    user = _register_with_device(auth_manager, "atom_untrust_ok", fp)
    _, sid = _device_and_session(db, user.id, fp)
    assert auth_manager.trust_device(user.id, fp) is True

    assert auth_manager.untrust_device(user.id, fp) is True
    assert auth_manager.is_trusted_device(user.id, fp) is False
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_sessions WHERE id = ?", (sid,))[
                "revoked"
            ]
        )
        == 1
    )
