"""Admin password sync must revoke auth_sessions atomically with the hash write.

Regression: ``_sync_password_to_auth_users`` issued the ``auth_users.password_hash``
UPDATE and the ``auth_sessions.revoked = 1`` UPDATE as two back-to-back autocommit
writes. SQLite commits each execute() immediately, so a crash -- or a failed
revoke -- between them left the new credential live while a token stolen under the
old one still authenticated. ``auth_sessions`` are verified only by the revoked
flag and token hash, with no password-version check, so the revoke is the sole
invalidation and cannot be split from the hash write.
"""

import pytest

import src.core.admin.auth.helpers as helpers

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    rowcount = 1


class _GapDB:
    """DB double: writes are staged and only applied on COMMIT.

    An autocommit write is recorded but never applied, modelling the window
    between the helper's two separate execute() calls in the vulnerable code.
    """

    def __init__(self, sessions, fail_revoke=False):
        self.sessions = list(sessions)
        self.hash = "oldhash"
        self.in_txn = False
        self._pending = []
        self.committed = False
        self.rolled_back = False
        self.executed = []
        self.fail_revoke = fail_revoke

    def fetch_one(self, sql, params=()):
        if "FROM auth_users WHERE username" in sql:
            return {"id": 7}
        return None

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((normalized, params, self.in_txn))
        if (
            self.fail_revoke
            and self.in_txn
            and normalized.startswith("UPDATE auth_sessions")
        ):
            raise RuntimeError("session store unavailable")
        if not self.in_txn:
            return _Cursor()
        self._pending.append((normalized, params))
        return _Cursor()

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []

    def commit(self):
        self.committed = True
        for sql, params in self._pending:
            self._apply(sql, params)
        self._pending = []
        self.in_txn = False

    def rollback(self):
        self.rolled_back = True
        self._pending = []
        self.in_txn = False

    def _apply(self, sql, params):
        if sql.startswith("UPDATE auth_users SET password_hash"):
            self.hash = params[0]
        elif sql.startswith("UPDATE auth_sessions SET revoked"):
            target = params[0]
            self.sessions = [row for row in self.sessions if row[0] != target]


def _wire(monkeypatch):
    monkeypatch.setattr("src.core.database.invalidate_pattern", lambda _pattern: None)


def test_hash_write_and_session_revoke_share_one_transaction(monkeypatch):
    _wire(monkeypatch)
    db = _GapDB(sessions=[(7, "token-7"), (9, "token-9")])

    helpers._sync_password_to_auth_users(db, "admin", "newhash")

    assert db.hash == "newhash"
    assert db.committed is True and db.rolled_back is False
    hash_writes = [
        was_in_txn
        for sql, _params, was_in_txn in db.executed
        if sql.startswith("UPDATE auth_users SET password_hash")
    ]
    revoke_writes = [
        was_in_txn
        for sql, _params, was_in_txn in db.executed
        if sql.startswith("UPDATE auth_sessions SET revoked")
    ]
    # Both writes must run inside the transaction so they commit together; a
    # post-commit-only revoke is precisely the stale-credential gap.
    assert hash_writes and all(hash_writes), hash_writes
    assert revoke_writes and all(revoke_writes), revoke_writes
    assert db.sessions == [(9, "token-9")]


def test_failed_revoke_rolls_back_hash_write(monkeypatch):
    _wire(monkeypatch)
    db = _GapDB(sessions=[(7, "token-7")], fail_revoke=True)

    # The helper logs and swallows DB failures (legacy contract); the invariant
    # is that neither write is applied when the revoke fails.
    helpers._sync_password_to_auth_users(db, "admin", "newhash")

    assert db.rolled_back is True
    assert db.committed is False
    assert db.hash == "oldhash"
    assert db.sessions == [(7, "token-7")]
