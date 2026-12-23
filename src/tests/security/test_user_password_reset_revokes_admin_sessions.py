"""A self-service password reset must retire admin-panel sessions too.

An account with admin privileges has BOTH an ``auth_users`` row (main-app
credential) and an ``admin_users`` row, and may hold an ``admin_sessions``
bearer token while using the main app. The user-facing password reset revokes
``auth_sessions``, OAuth grants/codes and trusted devices, but admin sessions
are validated solely by token hash, expiry and the account-locked flag -- there
is no password-version check. A stale admin token therefore kept working across
workers after the credential was reset. These tests pin the fail-closed
behaviour from an independent database connection (a second worker's view of
the shared store).
"""

import sqlite3
import time
import uuid

import pytest

from src.core.admin.auth.composer import AdminAuth
from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _WorkerDB:
    """A second, independent connection to the same on-disk DB (another worker)."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row

    def fetch_all(self, sql, params=()):
        return self.conn.execute(sql, params).fetchall()

    def fetch_one(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()

    def execute(self, sql, params=()):
        cursor = self.conn.execute(sql, params)
        # The production Database executes in autocommit mode; without the
        # commit this "second worker" would hold a write lock after the
        # sliding idle-deadline refresh.
        self.conn.commit()
        return cursor


def _db_path():
    from utils.config import _config_instance as loader

    return loader.config["database"]["path"]


def _make_admin(db, auth_manager, username, password):
    from src.core.admin.auth import create_session

    user = auth_manager.register(
        username=username, email=f"{username}@example.com", password=password
    )
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, 0, 0)",
        (user.id, username, row["password_hash"], f"{username}@example.com"),
    )
    return user.id, create_session(db, user.id)


def _make_reset_token(db, user_id):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    return full_token


def test_user_password_reset_revokes_admin_session_cross_worker(db, auth_manager):
    from src.core.admin.auth import validate_session

    uid, token = _make_admin(db, auth_manager, "admin_reset_probe", "TestPass123!")
    second_worker = AdminAuth(_WorkerDB(_db_path()))

    # Non-vacuous control: the token is a LIVE admin session on both workers
    # before the password reset.
    assert validate_session(db, token) == uid
    assert second_worker.validate_session(token) == uid

    reset_token = _make_reset_token(db, uid)
    assert auth_manager.reset_password(reset_token, "NewSecure456!") is True

    # After the credential transition neither worker may accept the token.
    assert validate_session(db, token) is None, "stale admin session survived locally"
    assert second_worker.validate_session(token) is None, (
        "stale admin session survived on the second worker"
    )


def test_user_password_reset_leaves_unrelated_admin_session(db, auth_manager):
    from src.core.admin.auth import validate_session

    uid, token = _make_admin(db, auth_manager, "admin_reset_target", "TestPass123!")
    other_uid, other_token = _make_admin(
        db, auth_manager, "admin_reset_other", "TestPass123!"
    )
    assert uid != other_uid

    reset_token = _make_reset_token(db, uid)
    assert auth_manager.reset_password(reset_token, "NewSecure456!") is True

    assert validate_session(db, token) is None
    assert validate_session(db, other_token) == other_uid, (
        "an unrelated admin session must not be revoked"
    )
