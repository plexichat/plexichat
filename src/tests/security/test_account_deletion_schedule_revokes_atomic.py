"""Account-deletion scheduling must commit its freeze state and session revoke atomically.

``DeletionMixin.schedule_account_deletion`` writes ``deletion_status = 'frozen'``,
inserts the deletion record and then calls ``logout_all()`` to retire every auth
session. SQLite runs with isolation_level=None (each execute() commits
immediately), so the old back-to-back autocommit writes left a half-transition:
a crash or a failed session revoke after the freeze left a *frozen* account whose
bearer sessions still worked, while a mid-sequence failure left a deletion record
for an account that was never frozen. These tests inject failures on the freeze
write and on the session revoke and require every write to roll back with it.
"""

import pytest

from src.core.auth.managers.deletion import DeletionMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    rowcount = 1


class _Crypto:
    def verify_password(self, supplied, stored):
        return supplied == "correct"


class _DeletionLog:
    def log_event(self, *args, **kwargs):
        return "checksum"


class _TxnDB:
    """DB double: writes persist only on commit; a txn failure discards them."""

    def __init__(self, fail_on=None):
        self.in_txn = False
        self._pending = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self.fail_on = fail_on
        self.state = {"frozen": 0, "records": 0, "sessions": 0}

    def fetch_one(self, sql, params=()):
        return {
            "username": "victim",
            "email_encrypted": None,
            "password_hash": "hash",
            "totp_enabled": 0,
            "totp_secret_encrypted": None,
        }

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.executed.append((norm, self.in_txn))
        if self.fail_on and self.fail_on in norm:
            raise RuntimeError("injected failure: " + norm)
        if self.in_txn:
            self._pending.append((norm, tuple(params)))
            return _Cursor()
        self._apply(norm)
        return _Cursor()

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []
        self.committed = False
        self.rolled_back = False

    def commit(self):
        for sql, _params in self._pending:
            self._apply(sql)
        self._pending = []
        self.in_txn = False
        self.committed = True

    def rollback(self):
        self._pending = []
        self.in_txn = False
        self.rolled_back = True

    def _apply(self, sql):
        if "deletion_status = 'frozen'" in sql:
            self.state["frozen"] += 1
        elif "INSERT INTO auth_deletion_records" in sql:
            self.state["records"] += 1
        elif "UPDATE auth_sessions SET revoked = 1" in sql:
            self.state["sessions"] += 1


class _Manager(DeletionMixin):
    def __init__(self, db):
        self._db = db
        self.crypto = _Crypto()
        self._config = {"account_deletion": {"grace_period_days": 30}}
        self.deletion_log = _DeletionLog()
        self.logout_calls = []

    def _check_and_record_2fa_attempt(self, user_id, *args, **kwargs):
        return None

    def _get_timestamp(self):
        return 1_700_000_000_000

    def _generate_id(self):
        return 99

    def logout_all(self, user_id, except_token=None):
        self.logout_calls.append(user_id)
        self._db.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
        )
        return 1


@pytest.fixture(autouse=True)
def _no_cache_side_effects(monkeypatch):
    monkeypatch.setattr(
        "src.core.auth.managers.deletion.invalidate_pattern", lambda *a, **k: None
    )


def test_all_deletion_writes_share_one_transaction():
    db = _TxnDB()
    manager = _Manager(db)

    assert manager.schedule_account_deletion(42, "correct") is True
    assert db.committed is True and db.rolled_back is False
    assert manager.logout_calls == [42]
    assert db.executed, "no writes were issued"
    assert all(was_in_txn for _sql, was_in_txn in db.executed), db.executed
    assert db.state == {"frozen": 1, "records": 1, "sessions": 1}


def test_freeze_write_failure_rolls_back_record_and_sessions():
    db = _TxnDB(fail_on="UPDATE auth_users SET deletion_status")
    with pytest.raises(RuntimeError):
        _Manager(db).schedule_account_deletion(42, "correct")
    assert db.rolled_back is True and db.committed is False
    assert db.state == {"frozen": 0, "records": 0, "sessions": 0}


def test_session_revoke_failure_rolls_back_freeze_and_record():
    db = _TxnDB(fail_on="UPDATE auth_sessions SET revoked")
    with pytest.raises(RuntimeError):
        _Manager(db).schedule_account_deletion(42, "correct")
    assert db.rolled_back is True and db.committed is False
    assert db.state == {"frozen": 0, "records": 0, "sessions": 0}
