"""An email change must retire the account's admin-panel sessions.

``update_user`` treats an address change as a credential transition: it
revokes every ``auth_sessions`` row created while the old address was on
file. But an admin-privileged account also holds ``admin_sessions`` rows,
which the admin panel validates by token hash + expiry only -- there is no
address or password-version check -- so a stolen admin bearer token kept
working on every worker after the victim switched recovery address to evict
an attacker. Password change/reset already delete those rows inside their
credential-write transaction; the email-change path must match.

Regression: changing the recovery address must delete admin sessions under
BOTH admin-id mappings (id-equality and username-linked) while leaving an
unrelated admin's session -- and every session on a non-email profile edit --
untouched.
"""

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption


def _register(auth_manager, label):
    name = f"{label}_{uuid.uuid4().hex[:8]}"
    email = f"{name}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, email, "TestPass123!")
    return user, email


def _insert_admin_session(db, session_id, admin_id, token):
    db.execute(
        "INSERT INTO admin_sessions (id, admin_id, token, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (session_id, admin_id, token, 1, 4_102_444_800_000),
    )


def _insert_admin_user(db, admin_id, username):
    db.execute(
        "INSERT INTO admin_users (id, username, password_hash, created_at)"
        " VALUES (?, ?, ?, ?)",
        (admin_id, username, "fake_hash_$test", 1),
    )


def _session_count(db, admin_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM admin_sessions WHERE admin_id = ?", (admin_id,)
    )
    return int(row["c"])


@pytest.mark.auth
class TestEmailChangeRevokesAdminSessions:
    def test_email_change_deletes_admin_sessions_both_mappings(self, db, auth_manager):
        user, _email = _register(auth_manager, "email_admin_revoke")
        base = int(uuid.uuid4().hex[:12], 16) + 10**15
        username_linked_admin_id = base + 1
        unrelated_admin_id = base + 2

        # Id-equality mapping: the admin row shares the auth user's id.
        _insert_admin_user(db, user.id, f"admin_{user.username}")
        _insert_admin_session(db, base + 11, user.id, f"tok-id-{base}")
        # Username mapping: a distinct admin row linked only by username.
        _insert_admin_user(db, username_linked_admin_id, user.username)
        _insert_admin_session(
            db, base + 12, username_linked_admin_id, f"tok-name-{base}"
        )
        # Control: an unrelated admin's session must survive.
        _insert_admin_user(db, unrelated_admin_id, f"other_{user.username}")
        _insert_admin_session(db, base + 13, unrelated_admin_id, f"tok-other-{base}")

        assert _session_count(db, user.id) == 1
        assert _session_count(db, username_linked_admin_id) == 1

        new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"
        auth_manager.update_user(user.id, email=new_email)

        assert _session_count(db, user.id) == 0
        assert _session_count(db, username_linked_admin_id) == 0
        assert _session_count(db, unrelated_admin_id) == 1

    def test_username_only_change_keeps_admin_sessions(self, db, auth_manager):
        user, _email = _register(auth_manager, "emadmkeep")
        base = int(uuid.uuid4().hex[:12], 16) + 10**15
        _insert_admin_user(db, user.id, f"admin_{user.username}")
        _insert_admin_session(db, base + 21, user.id, f"tok-keep-{base}")
        assert _session_count(db, user.id) == 1

        auth_manager.update_user(user.id, username=f"renamed_{user.username}")

        assert _session_count(db, user.id) == 1
