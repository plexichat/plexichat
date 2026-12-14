"""Client-secret rotation must not mint fresh credentials for a dead owner.

``regenerate_client_secret`` performs a credential-minting write (a fresh
client secret that authenticates OAuth code/refresh exchanges), but gated
only ownership. ``regenerate_bot_token``, webhook token/signing-key
rotation, session rotation and API access-token creation were already
gated on the owner's LIVE account state; this path was not. Rotating a
locked/being-deleted owner's secret handed that dead account a fresh
bearer secret that stayed dormant only while the lock held and revived
the moment an unlock cleared ``account_locked`` or a deletion was
cancelled. Gate the owner row under the held rotation transaction,
immediately before any write, and leave the old hash and grants untouched
on refusal.
"""

from types import SimpleNamespace

import pytest

from src.core.applications.exceptions import ApplicationAccessDeniedError
from src.core.applications.manager.application_crud import AppCRUDMixin

pytestmark = [pytest.mark.security, pytest.mark.unit, pytest.mark.applications]


class _Cursor:
    rowcount = 1


class _OwnerStateDB:
    """DB double staging writes until COMMIT (models the autocommit gap)."""

    def __init__(self, owner_row):
        self.owner_row = owner_row
        self.secret_hash = "oldhash"
        self.in_txn = False
        self._pending = []
        self.committed = False
        self.rolled_back = False
        self.executed = []
        # (was_in_txn,) per owner-state read, proving the gate ran under lock.
        self.owner_reads = []

    def fetch_one(self, sql, params=()):
        assert "FROM auth_users" in " ".join(str(sql).split())
        self.owner_reads.append(self.in_txn)
        return self.owner_row

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((normalized, params, self.in_txn))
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
            if sql.startswith("UPDATE app_applications SET client_secret_hash"):
                self.secret_hash = params[0]
        self._pending = []
        self.in_txn = False

    def rollback(self):
        self.rolled_back = True
        self._pending = []
        self.in_txn = False


def _manager(db):
    return SimpleNamespace(
        _db=db,
        get_application=lambda aid: SimpleNamespace(owner_id=42),
        _get_timestamp=lambda: 1700000000,
        _invalidate_app_meta_cache=lambda aid: None,
    )


def _rotate(db, owner_id=42, app_id=7):
    return AppCRUDMixin.regenerate_client_secret(_manager(db), owner_id, app_id)


def _assert_refused_without_writes(db):
    assert db.owner_reads and all(db.owner_reads), (
        "owner-state gate must run under the held rotation transaction"
    )
    assert db.executed == [], "refused rotation must not issue any write"
    assert db.secret_hash == "oldhash"
    assert db.committed is False
    assert db.rolled_back is True


def test_regenerate_rejects_locked_owner():
    db = _OwnerStateDB({"account_locked": 1, "deletion_status": "active"})

    with pytest.raises(ApplicationAccessDeniedError):
        _rotate(db)

    _assert_refused_without_writes(db)


def test_regenerate_rejects_frozen_owner():
    db = _OwnerStateDB({"account_locked": 0, "deletion_status": "frozen"})

    with pytest.raises(ApplicationAccessDeniedError):
        _rotate(db)

    _assert_refused_without_writes(db)


def test_regenerate_rejects_missing_owner_row():
    db = _OwnerStateDB(None)

    with pytest.raises(ApplicationAccessDeniedError):
        _rotate(db)

    _assert_refused_without_writes(db)


def test_regenerate_still_mints_for_active_owner():
    """Non-vacuity: a live owner's rotation is unaffected."""
    db = _OwnerStateDB({"account_locked": 0, "deletion_status": "active"})

    secret = _rotate(db)

    assert secret
    assert db.owner_reads and all(db.owner_reads)
    assert db.secret_hash != "oldhash"
    assert db.committed is True and db.rolled_back is False
    assert db.executed, "active-owner rotation must issue its writes"
