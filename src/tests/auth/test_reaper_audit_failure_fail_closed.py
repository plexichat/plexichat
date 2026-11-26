"""A failed deletion-audit append must never allow an irreversible reaper purge.

``DeletionLog.log_event`` returns ``None`` (not an exception) when the
tamper-evident chain cannot accept a row. ``AccountReaper.purge_user`` used to
ignore that return and erase the account, writing its only PURGED audit row
AFTER all erasure side effects. ``force_purge_account`` gained an audit-first
guard in 8b1c81ed, but the reaper path (scheduled harvest and direct callers)
still failed open when the audit backing store was unavailable.

These tests pin the audit-first invariant on the reaper path.
"""

import pytest

import src.core.auth.reaper as reaper_mod
from src.core.auth.reaper import AccountReaper

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _DB:
    def __init__(self):
        self.executed = []

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params or ())))

    def column_exists(self, table, col):
        return False


class _AuditLog:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def log_event(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _reaper(db, log, monkeypatch):
    monkeypatch.setattr(reaper_mod, "invalidate_pattern", lambda *a, **k: 0)
    monkeypatch.setattr(
        reaper_mod, "close_user_gateway_connections", lambda *a, **k: None
    )
    r = AccountReaper.__new__(AccountReaper)
    r._db = db
    r._auth = None
    r._log = log
    r._config = {}
    r._reaper_config = {}
    r._purge_suite_data = lambda uid: []
    r._purge_dsar_data = lambda uid: []
    return r


def _erased(db):
    return any(sql == "DELETE FROM auth_users WHERE id = ?" for sql, _ in db.executed)


def test_audit_failure_blocks_reaper_erasure(monkeypatch):
    db = _DB()
    log = _AuditLog(None)  # log_event reports a failed append via None
    r = _reaper(db, log, monkeypatch)

    with pytest.raises(RuntimeError, match="audit log unavailable"):
        r.purge_user(4242, "target-user")

    assert len(log.calls) == 1, "the deletion audit write must be attempted first"
    assert log.calls[0][0][1] == "PURGE_STARTED"
    assert db.executed == [], "erasure SQL ran despite a failed audit"
    assert not _erased(db)


def test_audit_exception_blocks_reaper_erasure(monkeypatch):
    db = _DB()
    log = _AuditLog(OSError("audit disk unavailable"))
    r = _reaper(db, log, monkeypatch)

    with pytest.raises(OSError):
        r.purge_user(4242, "target-user")

    assert db.executed == [], "erasure SQL ran after an audit exception"
    assert not _erased(db)


def test_audit_success_still_erases(monkeypatch):
    """Non-vacuous control: a successful append keeps the purge working."""
    db = _DB()
    log = _AuditLog("a" * 64)
    r = _reaper(db, log, monkeypatch)

    r.purge_user(4242, "target-user")

    assert len(log.calls) == 2, "preflight plus final PURGED audit"
    assert log.calls[0][0][1] == "PURGE_STARTED"
    assert log.calls[1][0][1] == "PURGED"
    assert _erased(db), "a successful audit must still allow erasure"
