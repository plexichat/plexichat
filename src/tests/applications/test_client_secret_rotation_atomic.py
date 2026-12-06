"""OAuth client-secret rotation must revoke tokens atomically with the hash write.

Regression: ``regenerate_client_secret`` issued the
``app_oauth_tokens.revoked = 1`` UPDATE and the
``app_applications.client_secret_hash`` UPDATE as two back-to-back autocommit
writes. SQLite commits each execute() immediately, so a crash -- or a failed
revoke -- between them left a half-rotation: the new secret was installed while
tokens minted under the old (possibly stolen) one still authenticated, or the
rotation aborted after consuming every token. Both writes must share one
transaction.
"""

from types import SimpleNamespace

import pytest

from src.core.applications.manager.application_crud import AppCRUDMixin

pytestmark = [pytest.mark.security, pytest.mark.unit, pytest.mark.applications]


class _Cursor:
    rowcount = 1


class _GapDB:
    """DB double that stages writes until COMMIT (models the autocommit gap)."""

    def __init__(self, tokens, fail_revoke=False):
        self.tokens = list(tokens)
        self.secret_hash = "oldhash"
        self.in_txn = False
        self._pending = []
        self.committed = False
        self.rolled_back = False
        self.executed = []
        self.fail_revoke = fail_revoke

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((normalized, params, self.in_txn))
        if (
            self.fail_revoke
            and self.in_txn
            and normalized.startswith("UPDATE app_oauth_tokens")
        ):
            raise RuntimeError("token store unavailable")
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
        if sql.startswith("UPDATE app_applications SET client_secret_hash"):
            self.secret_hash = params[0]
        elif sql.startswith("UPDATE app_oauth_tokens SET revoked"):
            app_id = params[0]
            self.tokens = [row for row in self.tokens if row[0] != app_id]


def _manager(db):
    return SimpleNamespace(
        _db=db,
        get_application=lambda aid: SimpleNamespace(owner_id=42),
        _get_timestamp=lambda: 1700000000,
        _invalidate_app_meta_cache=lambda aid: None,
    )


def _rotate(db, owner_id=42, app_id=7):
    return AppCRUDMixin.regenerate_client_secret(_manager(db), owner_id, app_id)


def test_hash_write_and_token_revoke_share_one_transaction():
    db = _GapDB(tokens=[(7, "token-7"), (9, "token-9")])

    secret = _rotate(db)

    assert secret
    assert db.secret_hash != "oldhash"
    assert db.committed is True and db.rolled_back is False
    hash_writes = [
        was_in_txn
        for sql, _params, was_in_txn in db.executed
        if sql.startswith("UPDATE app_applications SET client_secret_hash")
    ]
    revoke_writes = [
        was_in_txn
        for sql, _params, was_in_txn in db.executed
        if sql.startswith("UPDATE app_oauth_tokens SET revoked")
    ]
    # Both writes must run inside the transaction so they commit together;
    # autocommit writes (was_in_txn=False) are the stale-credential gap.
    assert hash_writes and all(hash_writes), hash_writes
    assert revoke_writes and all(revoke_writes), revoke_writes
    assert db.tokens == [(9, "token-9")]


def test_failed_revoke_rolls_back_hash_write():
    db = _GapDB(tokens=[(7, "token-7")], fail_revoke=True)

    with pytest.raises(RuntimeError, match="token store unavailable"):
        _rotate(db)

    assert db.rolled_back is True
    assert db.committed is False
    assert db.secret_hash == "oldhash"
    assert db.tokens == [(7, "token-7")]
