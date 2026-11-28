"""Passkey revocation must commit the credential-state write and session revokes atomically.

SQLite runs with ``isolation_level=None``: each ``execute()`` commits on its
own. ``revoke_passkey`` used to mark the passkey (and, for the last remaining
key, ``passkey_enabled``) as revoked through the WebAuthn backend and then
revoke every user session in a separate autocommit write. A failure (or crash)
between them left a half-transition: a lost/stolen security key was dead while
its bearer sessions were still live, so the remediation did not actually kick
the attacker out. These tests fail the old implementation and pass only when
the whole removal shares one transaction.
"""

import uuid
from typing import Any, Dict
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

SESSION_REVOKE_SQL = "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?"


class _InjectedFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on the session-revocation write."""


class _FakePasskeys:
    """Backend stand-in that refuses a revocation (control case only)."""

    def is_available(self) -> bool:
        return True

    def revoke_passkey(self, user_id: int, passkey_id: int) -> bool:
        return False


def _setup(db: Any, auth_manager: Any, monkeypatch: Any, label: str) -> Dict[str, int]:
    from src.core.auth._lazy import _get_auth_manager
    from src.core.auth.passkeys import PasskeyManager

    mgr = _get_auth_manager().get_instance()
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    session = auth_manager.create_session_for_user(user.id).session
    assert session is not None

    # Use the REAL WebAuthn backend so the credential-state writes are genuine
    # autocommit writes on the same handle the mixin uses for session revokes.
    real = PasskeyManager(db, crypto=mgr.crypto)
    real._ensure_tables()
    monkeypatch.setattr(mgr, "passkeys", real)

    pid = int(uuid.uuid4().int % 1_000_000_000_000) + 1_000_000
    now = real._get_timestamp()
    db.execute(
        "INSERT INTO auth_passkeys (id, user_id, credential_id, credential_public_key, "
        "sign_count, created_at, revoked) VALUES (?, ?, ?, ?, 0, ?, 0)",
        (pid, user.id, f"cred_{uuid.uuid4().hex}", b"fake-public-key", now),
    )
    db.execute("UPDATE auth_users SET passkey_enabled = 1 WHERE id = ?", (user.id,))

    # Non-vacuity: the credential and the session are both live before removal.
    assert (
        int(
            db.fetch_one("SELECT revoked FROM auth_passkeys WHERE id = ?", (pid,))[
                "revoked"
            ]
        )
        == 0
    )
    assert (
        int(
            db.fetch_one(
                "SELECT passkey_enabled FROM auth_users WHERE id = ?", (user.id,)
            )["passkey_enabled"]
        )
        == 1
    )
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_sessions WHERE id = ?", (session.id,)
            )["revoked"]
        )
        == 0
    )
    return {"uid": user.id, "pid": pid, "sid": session.id}


def test_session_revoke_failure_rolls_back_passkey_state(db, auth_manager, monkeypatch):
    ctx = _setup(db, auth_manager, monkeypatch, "pk_atomic_fail")
    real_execute = db.execute
    state: Dict[str, Any] = {"armed": True, "fired": []}

    def execute(sql, params=(), **kwargs):
        if state["armed"] and SESSION_REVOKE_SQL in " ".join(sql.split()):
            state["fired"].append(sql)
            raise _InjectedFailure("injected failure on session revoke")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", execute)
    try:
        with pytest.raises(_InjectedFailure):
            auth_manager.revoke_passkey(ctx["uid"], ctx["pid"])
    finally:
        state["armed"] = False
    assert state["fired"], "injection point was never reached"

    # Everything rolled back: the key is still live, passkey_enabled is still 1,
    # and the session the attacker holds is still live. The old autocommit code
    # left the key revoked while the session write never committed.
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_passkeys WHERE id = ?", (ctx["pid"],)
            )["revoked"]
        )
        == 0
    )
    assert (
        int(
            db.fetch_one(
                "SELECT passkey_enabled FROM auth_users WHERE id = ?", (ctx["uid"],)
            )["passkey_enabled"]
        )
        == 1
    )
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_sessions WHERE id = ?", (ctx["sid"],)
            )["revoked"]
        )
        == 0
    )


def test_successful_revoke_commits_passkey_state_and_sessions(
    db, auth_manager, monkeypatch
):
    ctx = _setup(db, auth_manager, monkeypatch, "pk_atomic_ok")
    assert auth_manager.revoke_passkey(ctx["uid"], ctx["pid"]) is True
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_passkeys WHERE id = ?", (ctx["pid"],)
            )["revoked"]
        )
        == 1
    )
    assert (
        int(
            db.fetch_one(
                "SELECT passkey_enabled FROM auth_users WHERE id = ?", (ctx["uid"],)
            )["passkey_enabled"]
        )
        == 0
    )
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_sessions WHERE id = ?", (ctx["sid"],)
            )["revoked"]
        )
        == 1
    )


def test_refused_backend_leaves_state_untouched(db, auth_manager, monkeypatch):
    from src.core.auth._lazy import _get_auth_manager

    ctx = _setup(db, auth_manager, monkeypatch, "pk_atomic_refused")
    monkeypatch.setattr(_get_auth_manager().get_instance(), "passkeys", _FakePasskeys())
    assert auth_manager.revoke_passkey(ctx["uid"], ctx["pid"]) is False
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_passkeys WHERE id = ?", (ctx["pid"],)
            )["revoked"]
        )
        == 0
    )
    assert (
        int(
            db.fetch_one(
                "SELECT revoked FROM auth_sessions WHERE id = ?", (ctx["sid"],)
            )["revoked"]
        )
        == 0
    )
