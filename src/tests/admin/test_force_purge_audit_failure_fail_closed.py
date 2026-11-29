"""A failed deletion-audit append must never allow an irreversible purge.

``DeletionLog.log_event`` returns ``None`` (not an exception) when the
tamper-evident chain cannot accept a row -- missing chain key, broken append,
or I/O failure. ``DeletionMixin.force_purge_account`` used to ignore that
return and fall straight into the reaper cascade, so a privileged purge could
erase an account with NO deletion-audit record at all. The approval gate is an
authorization check (and has a single-admin bypass), not an audit sink.

These tests pin the audit-first invariant: a failed append blocks every
erasure side effect, while a successful append still allows the purge.
"""

import pytest

from src.core.auth.managers.deletion import DeletionMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _DB:
    def __init__(self):
        self.executed = []
        self.purged_users = set()

    def fetch_one(self, sql, params=()):
        normalized = " ".join(sql.split())
        if normalized == "SELECT id FROM auth_users WHERE id = ?":
            # The reaper's final DELETE is the post-condition checked by
            # REAPER_PURGE_POSTCONDITION_GUARD. A real reaper removes the row;
            # the double must model that, otherwise force_purge correctly
            # fails closed and leaves the account for a later reaper retry.
            user_id = int(params[0]) if params else None
            return None if user_id in self.purged_users else {"id": user_id}
        return {"username": "target-user", "deletion_status": "frozen"}

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params or ())))


class _Manager:
    """Only the attributes ``force_purge_account`` actually reads."""

    def __init__(self, db, log):
        self._db = db
        self.deletion_log = log


class _AuditLog:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def log_event(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class _Reaper:
    instances = []

    def __init__(self, db, auth):
        self.db = db
        self.purged = []
        type(self).instances.append(self)

    def purge_user(self, user_id, username):
        self.purged.append((user_id, username))
        self.db.purged_users.add(user_id)


@pytest.fixture
def reaper(monkeypatch):
    _Reaper.instances = []
    monkeypatch.setattr("src.core.auth.reaper.AccountReaper", _Reaper)
    return _Reaper


def test_audit_failure_blocks_erasure(reaper):
    db = _DB()
    log = _AuditLog(None)  # log_event reports a failed append via None
    manager = _Manager(db, log)

    with pytest.raises(RuntimeError):
        DeletionMixin.force_purge_account(manager, 4242, admin_id=99)

    assert len(log.calls) == 1, "the deletion audit write must be attempted"
    assert reaper.instances == [], "reaper erasure ran despite a failed audit"
    assert db.executed == [], "erasure SQL ran despite a failed audit"


def test_audit_exception_blocks_erasure(reaper):
    db = _DB()
    log = _AuditLog(OSError("audit disk unavailable"))
    manager = _Manager(db, log)

    with pytest.raises(Exception):
        DeletionMixin.force_purge_account(manager, 4242, admin_id=99)

    assert reaper.instances == [], "reaper erasure ran after an audit exception"
    assert db.executed == [], "erasure SQL ran after an audit exception"


def test_audit_success_still_erases(reaper):
    """Non-vacuous control: a successful append keeps the purge working."""
    db = _DB()
    log = _AuditLog("a" * 64)
    manager = _Manager(db, log)

    result = DeletionMixin.force_purge_account(manager, 4242, admin_id=99)

    assert result is True
    assert len(log.calls) == 1, "the deletion audit write must be attempted"
    assert len(reaper.instances) == 1, "a successful audit must allow erasure"
    assert reaper.instances[0].purged == [(4242, "target-user")]
    assert any(
        sql == "DELETE FROM auth_deletion_records WHERE user_id = ?"
        for sql, _ in db.executed
    ), "successful audit must still erase the account"
    assert any(
        sql.startswith("UPDATE auth_users SET deletion_status = 'purged'")
        for sql, _ in db.executed
    ), "successful audit must still mark the account purged"
