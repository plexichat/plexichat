"""Admin self-service password rotation must evict admin sessions atomically.

``PasswordMixin.change_password`` / ``set_password`` / ``change_admin_password``
used to write the new ``admin_users.password_hash`` and then
``DELETE FROM admin_sessions`` as two back-to-back autocommit writes. Admin
bearer tokens are verified by token hash + expiry only (there is no
password-version check), so a crash or a failed DELETE between them left a
suspected-compromised admin still able to act with a token minted under the old
password. The hash write and the session eviction are one credential transition
and must commit together.
"""

import pytest

import src.core.admin.auth.password_mixin as pm

pytestmark = [pytest.mark.security, pytest.mark.unit]

OLD = "old-hash"
NEW = "new-hash"
STRONG = "Cf7!vL2qP9xR4zM8bK3t"


class _TxnFailure(RuntimeError):
    pass


class _Cursor:
    rowcount = 1


class _GapDB:
    """Stateful double: writes stage until COMMIT; injection fails the DELETE."""

    def __init__(self, sessions, fail_delete=False):
        self.sessions = list(sessions)  # (admin_id, token) in admin_sessions
        self.hash = OLD
        self.auth_hash = OLD
        self.auth_sessions = [(7, "user-token")]
        self.executed = []
        self.in_txn = False
        self._pending = []
        self.committed = 0
        self.rolled_back = 0
        self.fail_delete = fail_delete

    def fetch_one(self, sql, params=()):
        norm = " ".join(sql.split())
        if "FROM admin_users" in norm and "password_hash" in norm:
            return {"password_hash": self.hash, "username": "admin"}
        if "FROM admin_users" in norm and "username" in norm:
            return {"username": "admin"}
        if "FROM auth_users WHERE username" in norm:
            return {"id": 7}
        return None

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((norm, params, self.in_txn))
        if self.fail_delete and norm.startswith("DELETE FROM admin_sessions"):
            raise _TxnFailure("admin session store unavailable")
        if not self.in_txn:
            self._apply(norm, params)
            return _Cursor()
        self._pending.append((norm, params))
        return _Cursor()

    def _apply(self, norm, params):
        if norm.startswith("UPDATE admin_users SET password_hash"):
            self.hash = params[0]
        elif norm.startswith("DELETE FROM admin_sessions WHERE admin_id"):
            target = params[0]
            self.sessions = [row for row in self.sessions if row[0] != target]
        elif norm.startswith("UPDATE auth_users SET password_hash"):
            self.auth_hash = params[0]
        elif norm.startswith("UPDATE auth_sessions SET revoked"):
            self.auth_sessions = []

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []

    def commit(self):
        self.committed += 1
        for norm, params in self._pending:
            self._apply(norm, params)
        self._pending = []
        self.in_txn = False

    def rollback(self):
        self.rolled_back += 1
        self._pending = []
        self.in_txn = False


def _wire(monkeypatch):
    monkeypatch.setattr("src.core.database.invalidate_pattern", lambda _p: None)
    # change_password charges the account-scoped password budget before it
    # verifies the credential. Keep that security gate in place; grant the
    # budget in the double so the rotation under test is actually reached.
    monkeypatch.setattr(
        "src.core.database.check_rate_limit", lambda *_a, **_k: (True, 5)
    )
    monkeypatch.setattr("src.utils.encryption.hash_password", lambda _pw: NEW)
    monkeypatch.setattr("src.utils.encryption.verify_password", lambda _pw, _h: True)


def _mixin(db):
    mixin = pm.PasswordMixin()
    mixin._db = db
    return mixin


PATHS = [
    ("change_password", (OLD, STRONG)),
    ("set_password", (STRONG,)),
    ("change_admin_password", (OLD, STRONG)),
]


@pytest.mark.parametrize("method,args", PATHS)
def test_hash_write_and_admin_session_eviction_share_one_transaction(
    monkeypatch, method, args
):
    _wire(monkeypatch)
    db = _GapDB(sessions=[(7, "target-a"), (7, "target-b"), (9, "other")])

    ok, message = getattr(_mixin(db), method)(7, *args)

    assert ok is True, message
    assert db.hash == NEW
    assert db.sessions == [(9, "other")], "every target admin session must be evicted"
    # One transaction for the hash+eviction, one for the auth_users sync.
    assert db.committed == 2, db.committed
    hash_writes = [
        in_txn
        for sql, _p, in_txn in db.executed
        if sql.startswith("UPDATE admin_users SET password_hash")
    ]
    evictions = [
        in_txn
        for sql, _p, in_txn in db.executed
        if sql.startswith("DELETE FROM admin_sessions WHERE admin_id")
    ]
    assert hash_writes and all(hash_writes), hash_writes
    assert evictions and all(evictions), evictions


@pytest.mark.parametrize("method,args", PATHS)
def test_failed_session_eviction_rolls_back_the_password_hash(
    monkeypatch, method, args
):
    _wire(monkeypatch)
    db = _GapDB(sessions=[(7, "target-a")], fail_delete=True)

    with pytest.raises(_TxnFailure):
        getattr(_mixin(db), method)(7, *args)

    assert db.rolled_back == 1
    assert db.committed == 0, "the hash write must not commit on a failed eviction"
    assert db.hash == OLD, "password must stay unchanged when eviction fails"
    assert db.sessions == [(7, "target-a")], "no session may be evicted on rollback"
