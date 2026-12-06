"""Account lock must retire OAuth grants/codes of bot-backed applications.

``lock_user`` bulk-disables every bot owned by the locked user with a direct
``auth_bots.disabled = 1`` write. The dedicated ``disable_bot`` path also
revokes every grant/code minted for the application backed by that bot, but
the bulk path bypassed it. OAuth verification checks only the AUTHORIZING
user's live account state, so a token/code issued to a different user kept
working after the bot's owner was suspended. Pin the missing cleanup here.
"""

import sqlite3

import pytest

from src.core.admin import users as admin_users

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _DB:
    """Thin sqlite3 wrapper exposing the DB API surface lock_user uses."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.isolation_level = None
        self.conn.executescript(
            """
            CREATE TABLE auth_users (id INTEGER PRIMARY KEY, username TEXT, account_locked INTEGER DEFAULT 0, locked_until INTEGER, failed_login_attempts INTEGER DEFAULT 0);
            CREATE TABLE auth_bots (id INTEGER PRIMARY KEY, owner_id INTEGER, disabled INTEGER DEFAULT 0, token_hash TEXT);
            CREATE TABLE app_applications (id INTEGER PRIMARY KEY, owner_id INTEGER, bot_id INTEGER);
            CREATE TABLE app_oauth_tokens (id INTEGER PRIMARY KEY, application_id INTEGER, user_id INTEGER, revoked INTEGER DEFAULT 0, access_token_hash TEXT);
            CREATE TABLE app_oauth_codes (id INTEGER PRIMARY KEY, application_id INTEGER, user_id INTEGER, used INTEGER DEFAULT 0, code_hash TEXT);
            CREATE TABLE auth_email_tokens (id INTEGER PRIMARY KEY, user_id INTEGER, token_type TEXT, used INTEGER DEFAULT 0);
            CREATE TABLE auth_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER DEFAULT 0);
            CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, token TEXT, created_at INTEGER, expires_at INTEGER);
            CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT);
            """
        )
        self.conn.executemany("INSERT INTO auth_users (id) VALUES (?)", [(1,), (2,)])
        # Owner 1 owns bot 10, which backs application 20.
        self.conn.execute(
            "INSERT INTO auth_bots (id, owner_id, disabled) VALUES (10, 1, 0)"
        )
        self.conn.execute(
            "INSERT INTO app_applications (id, owner_id, bot_id) VALUES (20, 1, 10)"
        )
        # Control: application 21 has no bot (or an unrelated one).
        self.conn.execute(
            "INSERT INTO app_applications (id, owner_id, bot_id) VALUES (21, 2, NULL)"
        )
        # Grants/codes issued to user 2 for both applications.
        self.conn.execute(
            "INSERT INTO app_oauth_tokens (id, application_id, user_id, revoked) VALUES (30, 20, 2, 0)"
        )
        self.conn.execute(
            "INSERT INTO app_oauth_codes (id, application_id, user_id, used) VALUES (31, 20, 2, 0)"
        )
        self.conn.execute(
            "INSERT INTO app_oauth_tokens (id, application_id, user_id, revoked) VALUES (40, 21, 2, 0)"
        )
        self.conn.execute(
            "INSERT INTO app_oauth_codes (id, application_id, user_id, used) VALUES (41, 21, 2, 0)"
        )

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def fetch_all(self, sql, params=()):
        return self.conn.execute(sql, params).fetchall()

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.execute("COMMIT")

    def rollback(self):
        self.conn.execute("ROLLBACK")


@pytest.fixture(autouse=True)
def _no_cache_side_effects(monkeypatch):
    monkeypatch.setattr(
        "src.core.auth.privilege_cache.invalidate_privilege_caches",
        lambda: None,
    )


def _scalar(db, sql):
    row = db.conn.execute(sql).fetchone()
    return row[0] if row is not None else None


def test_lock_user_retires_bot_backed_app_grants_and_codes():
    db = _DB()

    assert admin_users.lock_user(db, 1, 3600, None) is True

    # The owner's own state transition landed.
    assert _scalar(db, "SELECT account_locked FROM auth_users WHERE id = 1") == 1
    assert _scalar(db, "SELECT disabled FROM auth_bots WHERE id = 10") == 1
    # The bot-backed application's credentials are consumed in the same lock.
    assert _scalar(db, "SELECT revoked FROM app_oauth_tokens WHERE id = 30") == 1
    assert _scalar(db, "SELECT used FROM app_oauth_codes WHERE id = 31") == 1
    # An unrelated application's credentials are not collateral damage.
    assert _scalar(db, "SELECT revoked FROM app_oauth_tokens WHERE id = 40") == 0
    assert _scalar(db, "SELECT used FROM app_oauth_codes WHERE id = 41") == 0
    # The authorizing user was not locked.
    assert _scalar(db, "SELECT account_locked FROM auth_users WHERE id = 2") == 0


def test_bot_app_grant_cleanup_is_idempotent_and_rollback_safe():
    db = _DB()
    admin_users.lock_user(db, 1, 3600, None)
    admin_users.lock_user(db, 1, 3600, None)

    assert _scalar(db, "SELECT revoked FROM app_oauth_tokens WHERE id = 30") == 1
    assert _scalar(db, "SELECT used FROM app_oauth_codes WHERE id = 31") == 1
    assert _scalar(db, "SELECT revoked FROM app_oauth_tokens WHERE id = 40") == 0
