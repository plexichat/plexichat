"""Revoking an authorized app must revoke its pending OAuth codes atomically.

``revoke_authorized_app`` writes ``app_oauth_tokens.revoked = 1`` and then
issues a separate ``UPDATE app_oauth_codes SET used = 1``. SQLite runs with
``isolation_level=None`` (each ``execute()`` commits immediately), so without a
shared transaction a crash or a failed code revoke after the state write left a
revoked grant whose pre-issued authorization codes were still live: a bearer
code could be exchanged for a brand-new access/refresh pair that never sees
``revoked = 1``. Both writes must share one transaction so a failure anywhere
rolls the whole revocation back.
"""

import pytest

from src.core.applications.exceptions import ApplicationNotFoundError
from src.core.applications.manager.bot_management import BotManagementMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

TOKEN_ID = 11
USER_ID = 7
APP_ID = 55


class _Cursor:
    def __init__(self, rowcount=1):
        self.rowcount = rowcount

    def close(self):
        pass


class _TxnDB:
    """DB double: writes persist only on commit; a failure discards them."""

    def __init__(self, fail_on=None, token_rows=1):
        self.fail_on = fail_on
        self.token_rows = token_rows
        self.in_txn = False
        self._pending = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self.token_revoked = False
        self.codes_used = False

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []
        self.committed = False
        self.rolled_back = False

    def commit(self):
        for sql, params in self._pending:
            self._apply(sql)
        self._pending = []
        self.in_txn = False
        self.committed = True

    def rollback(self):
        self._pending = []
        self.in_txn = False
        self.rolled_back = True

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.executed.append((norm, self.in_txn))
        if self.fail_on and self.fail_on in norm:
            raise RuntimeError("injected failure: " + norm)
        rowcount = self.token_rows if norm.startswith("UPDATE app_oauth_tokens") else 1
        if self.in_txn:
            self._pending.append((norm, tuple(params)))
        else:
            self._apply(norm)
        return _Cursor(rowcount)

    def fetch_one(self, sql, params=()):
        return {"application_id": APP_ID}

    def _apply(self, norm):
        if norm.startswith("UPDATE app_oauth_tokens SET revoked"):
            self.token_revoked = True
        elif norm.startswith("UPDATE app_oauth_codes SET used"):
            self.codes_used = True


def _manager(db):
    mgr = BotManagementMixin()
    mgr._db = db
    return mgr


def _writes(db, prefix):
    return [(sql, in_txn) for sql, in_txn in db.executed if sql.startswith(prefix)]


def test_state_write_and_code_revoke_share_one_transaction():
    db = _TxnDB()
    assert _manager(db).revoke_authorized_app(TOKEN_ID, USER_ID) is True

    assert db.committed is True and db.rolled_back is False
    assert db.token_revoked is True and db.codes_used is True
    state_writes = _writes(db, "UPDATE app_oauth_tokens SET revoked")
    revoke_writes = _writes(db, "UPDATE app_oauth_codes SET used")
    assert state_writes and revoke_writes, db.executed
    assert all(in_txn for _sql, in_txn in state_writes), state_writes
    assert all(in_txn for _sql, in_txn in revoke_writes), revoke_writes


def test_code_revoke_failure_rolls_back_token_state():
    db = _TxnDB(fail_on="UPDATE app_oauth_codes SET used")

    with pytest.raises(RuntimeError):
        _manager(db).revoke_authorized_app(TOKEN_ID, USER_ID)

    assert db.rolled_back is True and db.committed is False
    assert db.token_revoked is False, "token state must roll back with failed revoke"
    assert db.codes_used is False


def test_zero_row_token_write_prevents_code_revoke():
    db = _TxnDB(token_rows=0)

    with pytest.raises(ApplicationNotFoundError):
        _manager(db).revoke_authorized_app(TOKEN_ID, USER_ID)

    assert db.rolled_back is True and db.committed is False
    assert not _writes(db, "UPDATE app_oauth_codes SET used"), (
        "no code revoke may run when the token write matched no rows"
    )
    assert db.token_revoked is False
