"""SEC-185: account-deletion scheduling must not apply a stale authority snapshot.

``DeletionMixin.schedule_account_deletion`` verified the password/2FA against a
single ``SELECT`` and then froze the account with an unconditional
``UPDATE auth_users ... WHERE id = ?``. A credential rotation (password or 2FA
change) or a concurrent deletion claim between that read and the write let a
stale caller freeze the account and insert a deletion record. The fix
recomputes the credential/status predicate inside the UPDATE's WHERE and fails
closed on a zero or untrustworthy rowcount, before inserting the successor
record, so a lost race leaves no orphan row.
"""

import sqlite3

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.managers import deletion as deletion_mod
from src.core.auth.managers.deletion import DeletionMixin

pytestmark = pytest.mark.unit

DDL = """
CREATE TABLE auth_users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    email_encrypted TEXT,
    password_hash TEXT,
    totp_enabled INTEGER DEFAULT 0,
    totp_secret_encrypted TEXT,
    deletion_status TEXT NOT NULL DEFAULT 'active',
    deletion_at INTEGER
);
CREATE TABLE auth_deletion_records (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    identifier_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    scheduled_at INTEGER NOT NULL
);
CREATE TABLE admin_users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL
);
CREATE TABLE admin_sessions (
    id INTEGER PRIMARY KEY,
    admin_id INTEGER NOT NULL,
    token TEXT,
    created_at INTEGER,
    expires_at INTEGER
);
"""

PASSWORD = "TestPass123!"
STORED_HASH = "HASH:" + PASSWORD
_NO_OVERRIDE = object()


class _FakeCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _FakeCrypto:
    def verify_password(self, password, stored):
        return stored == "HASH:" + password


class _FakeDeletionLog:
    def __init__(self):
        self.events = []

    def log_event(self, user_id, kind, identifier, details):
        self.events.append((user_id, kind, details))


class RacingDB:
    """Real in-memory SQLite that injects a concurrent write after the read."""

    def __init__(
        self,
        *,
        two_factor=False,
        race_sql=None,
        race_params=(),
        force_rowcount=_NO_OVERRIDE,
    ):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        secret = "ENC:secret-v1" if two_factor else None
        self.conn.execute(
            "INSERT INTO auth_users "
            "(id, username, password_hash, totp_enabled, totp_secret_encrypted, "
            "deletion_status) VALUES (100, 'victim', ?, ?, ?, 'active')",
            (STORED_HASH, 1 if two_factor else 0, secret),
        )
        self.conn.commit()
        self.race_sql = race_sql
        self.race_params = race_params
        self.force_rowcount = force_rowcount
        self.raced = False
        self.update_sqls = []

    def fetch_one(self, query, params=None):
        cur = self.conn.execute(query, params or ())
        row = cur.fetchone()
        if row is None:
            return None
        result = dict(row)
        if not self.raced and self.race_sql and "FROM auth_users" in query:
            self.raced = True
            self.conn.execute(self.race_sql, self.race_params)
            self.conn.commit()
        return result

    def execute(self, query, params=None):
        if "UPDATE auth_users" in query:
            self.update_sqls.append((query, tuple(params or ())))
        cur = self.conn.execute(query, params or ())
        self.conn.commit()
        if self.force_rowcount is not _NO_OVERRIDE:
            return _FakeCursor(self.force_rowcount)
        return cur


class Service(DeletionMixin):
    def __init__(self, db):
        self._db = db
        self._config = {}
        self._next_id = [5000]
        self.crypto = _FakeCrypto()
        self.deletion_log = _FakeDeletionLog()
        self.logged_out = []

    def _get_timestamp(self):
        return 1000

    def _generate_id(self):
        self._next_id[0] += 1
        return self._next_id[0]

    def logout_all(self, user_id):
        self.logged_out.append(user_id)


@pytest.fixture(autouse=True)
def _fake_totp(monkeypatch):
    monkeypatch.setattr(
        deletion_mod.totp_module, "decrypt_totp_secret", lambda enc: "secret"
    )
    monkeypatch.setattr(
        deletion_mod.totp_module, "verify_totp_code", lambda *a, **k: True
    )


def _user(db):
    row = db.conn.execute("SELECT * FROM auth_users WHERE id = 100").fetchone()
    return dict(row)


def _record_count(db):
    return db.conn.execute("SELECT COUNT(*) FROM auth_deletion_records").fetchone()[0]


def test_schedule_succeeds_when_state_is_unchanged():
    db = RacingDB()
    svc = Service(db)
    assert svc.schedule_account_deletion(100, PASSWORD) is True

    row = _user(db)
    assert row["deletion_status"] == "frozen"
    assert row["deletion_at"] == 1000 + 30 * 86400 * 1000
    assert _record_count(db) == 1
    assert svc.logged_out == [100]
    assert svc.deletion_log.events[0][1] == "SCHEDULED"

    # The write must recompute the predicate in SQL, not just trust the read.
    cas, params = db.update_sqls[0]
    assert "deletion_status = 'active'" in cas
    assert "password_hash = ?" in cas
    assert "totp_enabled" in cas
    assert "totp_secret_encrypted" in cas
    assert STORED_HASH in params


def test_concurrent_password_rotation_denies_stale_caller():
    db = RacingDB(
        race_sql="UPDATE auth_users SET password_hash = 'HASH:rotated' WHERE id = 100"
    )
    svc = Service(db)
    with pytest.raises(InvalidCredentialsError):
        svc.schedule_account_deletion(100, PASSWORD)

    row = _user(db)
    assert row["password_hash"] == "HASH:rotated"
    assert row["deletion_status"] == "active"
    assert row["deletion_at"] is None
    assert _record_count(db) == 0  # no orphan deletion record
    assert svc.logged_out == []
    assert svc.deletion_log.events == []


def test_concurrent_2fa_enable_denies_stale_caller():
    db = RacingDB(
        race_sql="UPDATE auth_users SET totp_enabled = 1, "
        "totp_secret_encrypted = 'ENC:secret-v2' WHERE id = 100"
    )
    svc = Service(db)
    with pytest.raises(InvalidCredentialsError):
        svc.schedule_account_deletion(100, PASSWORD)

    row = _user(db)
    assert row["deletion_status"] == "active"
    assert _record_count(db) == 0


def test_concurrent_2fa_secret_rotation_denies_stale_caller():
    db = RacingDB(
        two_factor=True,
        race_sql="UPDATE auth_users SET totp_secret_encrypted = 'ENC:secret-v2' "
        "WHERE id = 100",
    )
    svc = Service(db)
    with pytest.raises(InvalidCredentialsError):
        svc.schedule_account_deletion(100, PASSWORD, totp_code="123456")

    row = _user(db)
    assert row["deletion_status"] == "active"
    assert _record_count(db) == 0


def test_concurrent_deletion_claim_denies_second_caller():
    db = RacingDB(
        race_sql="UPDATE auth_users SET deletion_status = 'frozen', "
        "deletion_at = 4321 WHERE id = 100"
    )
    svc = Service(db)
    with pytest.raises(InvalidCredentialsError):
        svc.schedule_account_deletion(100, PASSWORD)

    row = _user(db)
    assert row["deletion_status"] == "frozen"
    assert row["deletion_at"] == 4321
    assert _record_count(db) == 0


@pytest.mark.parametrize("bad_rowcount", [0, -1, None, True, False])
def test_untrustworthy_rowcount_fails_closed(bad_rowcount):
    db = RacingDB(force_rowcount=bad_rowcount)
    svc = Service(db)
    with pytest.raises(InvalidCredentialsError):
        svc.schedule_account_deletion(100, PASSWORD)

    # Denial happens before the INSERT, so no orphan record is ever created.
    assert _record_count(db) == 0
    assert svc.deletion_log.events == []
