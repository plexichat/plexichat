"""The approval consume must fail closed with a uniform error shape.

``require_approved_request`` swallowed a failed gate SELECT into a structured
403, but a failure of the atomic consume UPDATE escaped as an unhandled
exception (typically a 500 whose text could include backend internals). The
error shape therefore depended on *where* the database failed. Every gate
failure now produces the same structured 403 with a fixed, safe message.
"""

import pytest
from fastapi import HTTPException

from src.api.routes.admin import utils as admin_utils
from src.core.admin import read_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount=1):
        self.rowcount = rowcount


class _GateDB:
    """One approved row; the consume UPDATE can be forced to fail."""

    def __init__(self, consume_error=None, rowcount=1, approved=True):
        self.consume_error = consume_error
        self.rowcount = rowcount
        self.consume_calls = 0
        self.approved = approved

    def fetch_one(self, sql, params=()):
        return {"admin_count": 3, "approval_id": 4242 if self.approved else None}

    def execute(self, sql, params=()):
        self.consume_calls += 1
        if self.consume_error is not None:
            raise self.consume_error
        return _Cursor(self.rowcount)


def _wire(monkeypatch, db):
    monkeypatch.setattr("src.api.get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: (
            {"approval_workflows": {"single_admin_bypass": True}}
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(read_cache, "invalidate_approval_caches", lambda: None)


def _deny(action, context=None):
    with pytest.raises(HTTPException) as exc:
        if context is None:
            admin_utils.require_approved_request(action)
        else:
            admin_utils.require_approved_request(action, context)
    return exc.value


def _expected_detail(action):
    return {
        "error": {
            "code": 403,
            "message": (
                f"Action '{action}' requires an approved request "
                "(POST /approvals/request) before it can be executed"
            ),
        }
    }


def test_consume_db_failure_matches_every_other_gate_denial(monkeypatch):
    """A failed consume and a missing approval are indistinguishable to clients."""
    _wire(monkeypatch, _GateDB(approved=False))
    missing = _deny("migrations.run")
    assert missing.status_code == 403
    assert missing.detail == _expected_detail("migrations.run")

    secret = "psycopg2.OperationalError: db-internal:5432 password=hunter2"
    db = _GateDB(consume_error=RuntimeError(secret))
    _wire(monkeypatch, db)
    failed = _deny("migrations.run")
    assert db.consume_calls == 1
    assert failed.status_code == missing.status_code
    assert failed.detail == missing.detail
    assert secret not in str(failed.detail)
    assert failed.__suppress_context__  # no chained DB exception escapes


def test_consume_db_failure_is_uniform_for_bound_actions(monkeypatch):
    """Bound (artifact/user) consumes use the same denial, leaking no paths."""
    secret = "sqlite3.OperationalError: unable to open /srv/private/secrets.db"
    db = _GateDB(consume_error=OSError(secret))
    _wire(monkeypatch, db)
    exc = _deny("users.delete", (111, 200))
    assert exc.status_code == 403
    assert exc.detail == _expected_detail("users.delete")
    assert "/srv/private/secrets.db" not in str(exc.detail)


def test_read_failure_and_race_still_share_the_same_error_shape(monkeypatch):
    """The pre-existing fail-closed paths were not changed by the fix."""

    class ReadFailDB(_GateDB):
        def fetch_one(self, sql, params=()):
            raise RuntimeError("read side secrets: DSN=postgres://internal")

    class RaceDB(_GateDB):
        def __init__(self):
            super().__init__(rowcount=0)

    _wire(monkeypatch, ReadFailDB())
    read_exc = _deny("migrations.rollback")

    _wire(monkeypatch, RaceDB())
    race_exc = _deny("migrations.rollback")

    assert read_exc.status_code == race_exc.status_code == 403
    assert read_exc.detail == race_exc.detail == _expected_detail("migrations.rollback")
    assert "DSN=postgres://internal" not in str(read_exc.detail)
