"""API access-token rotation must revoke the old token atomically.

Regression: ``rotate_api_access_token`` issued the new-token INSERT, the scope
copies and the old-token ``revoked = 1`` UPDATE as back-to-back autocommit
writes. SQLite commits each execute() immediately, so a crash or a failed
scope/revoke write between them left a half-rotation: the new credential was
live while the rotated-away (possibly stolen) token still authenticated. All
writes must share one transaction.
"""

from types import SimpleNamespace

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.core.auth.managers.api_token import ApiTokenMixin

pytestmark = [pytest.mark.security, pytest.mark.unit, pytest.mark.auth]


class _GapDB:
    """DB double that records whether each write ran inside a transaction."""

    def __init__(self, fail_revoke=False):
        self.in_txn = False
        self.committed = False
        self.rolled_back = False
        self.writes = []  # (normalized_sql, was_in_txn)
        self.fail_revoke = fail_revoke

    @property
    def in_transaction(self):
        return self.in_txn

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        self.writes.append((normalized, self.in_txn))
        if (
            self.fail_revoke
            and self.in_txn
            and normalized.startswith("UPDATE auth_api_access_tokens SET revoked")
        ):
            raise RuntimeError("token store unavailable")
        return SimpleNamespace(rowcount=1)

    def fetch_one(self, sql, params=()):
        # Only the rotation's "existing token" lookup reaches the double.
        return {
            "id": 11,
            "name": "rotated",
            "description": None,
            "expires_at": None,
            "scope_mode": "none",
            "revoked": 0,
            "token_index": "11-verified-index",
            "token_encrypted": "11-verified-ciphertext",
        }

    def begin_transaction(self):
        self.in_txn = True

    def commit(self):
        self.committed = True
        self.in_txn = False

    def rollback(self):
        self.rolled_back = True
        self.in_txn = False


class _RotationManager(ApiTokenMixin):
    def __init__(self, db):
        self._db = db

    def _get_timestamp(self):
        return 1700000000

    def _log_audit(self, *args, **kwargs):
        return None

    # Stub the helper writes so each is exercised through the DB double.
    def create_api_access_token(self, **kwargs):
        self._db.execute(
            "INSERT INTO auth_api_access_tokens (id, name) VALUES (?, ?)",
            (99, "rotated"),
        )
        return SimpleNamespace(id=99)

    def list_api_access_token_scopes(self, token_id):
        return [{"scope_type": "guild", "value": "1"}]

    def add_api_access_token_scope(self, *args, **kwargs):
        self._db.execute(
            "INSERT INTO auth_api_access_token_scopes (token_id, scope_type) VALUES (?, ?)",
            (99, "guild"),
        )
        return {}

    def revoke_api_access_token(self, token_id, rotated_by, expected=None):
        # Rotation must hand the revoke the snapshot it verified; the revoke
        # then re-asserts those values so a stale claim matches no row.
        assert expected is not None, "rotation must claim a verified snapshot"
        self._db.execute(
            "UPDATE auth_api_access_tokens SET revoked = 1, revoked_at = ?, revoked_by = ? "
            "WHERE id = ? AND revoked = 0 AND token_index = ? "
            "AND COALESCE(token_encrypted, '') = COALESCE(?, '')",
            (
                1700000000,
                rotated_by,
                token_id,
                expected["token_index"],
                expected["token_encrypted"],
            ),
        )
        return True


def _rotate(db):
    return _RotationManager(db).rotate_api_access_token(11, 7)


@pytest.mark.parametrize("actor", [None, True, "7", 7.0])
def test_rotate_without_genuine_admin_actor_fails_closed(actor):
    # Regression: ``rotated_by`` was Optional and an absent actor rotated
    # the credential anyway (revoke/create accept None for system tokens).
    # An absent or non-genuine actor must be denied before any write.
    db = _GapDB()

    with pytest.raises(PermissionDeniedError):
        _RotationManager(db).rotate_api_access_token(11, actor)

    assert db.writes == []
    assert db.committed is False and db.rolled_back is False


@pytest.mark.parametrize("actor", [None, True, "7", 7.0])
def test_unrevoke_without_genuine_admin_actor_fails_closed(actor):
    # Regression: ``unrevoked_by`` was Optional and an absent actor
    # resurrected the revoked bearer secret anyway. Unrevoke is the
    # credential-lifecycle sibling of rotation (it restores the exact
    # secret a revocation disabled), so an absent or non-genuine actor
    # must be denied before any write, exactly as rotate now requires.
    db = _GapDB()

    with pytest.raises(PermissionDeniedError):
        _RotationManager(db).unrevoke_api_access_token(11, actor)

    assert db.writes == []


def test_unrevoke_with_genuine_admin_actor_still_works(monkeypatch):
    db = _GapDB()
    monkeypatch.setattr(
        "src.core.auth.managers.api_token.invalidate_pattern", lambda *_a, **_k: None
    )
    monkeypatch.setattr(
        "src.core.auth.managers.api_token._invalidate_api_token_verify_cache",
        lambda: None,
    )

    assert _RotationManager(db).unrevoke_api_access_token(11, 7) is True
    assert len(db.writes) == 1
    assert db.writes[0][0].startswith(
        "UPDATE auth_api_access_tokens SET revoked = 0"
    )


@pytest.mark.parametrize("actor", [None, True, "7", 7.0])
def test_update_without_genuine_admin_actor_fails_closed(actor):
    # Regression: ``updated_by`` was Optional and only reached the audit
    # detail, so an absent actor could clear expiry / set scope_mode="none"
    # (weakening the credential or reviving it permanently) with no
    # authenticated admin attached. Deny before any read or write.
    db = _GapDB()

    with pytest.raises(PermissionDeniedError):
        _RotationManager(db).update_api_access_token(
            11, actor, clear_expiry=True, scope_mode="none"
        )

    assert db.writes == []


@pytest.mark.parametrize("actor", [None, True, "7", 7.0])
def test_add_scope_without_genuine_admin_actor_fails_closed(actor):
    # Regression: ``created_by`` was Optional and only stored on the scope
    # row, so an absent actor could widen an enforce-mode token's IP
    # allow-list with no authenticated admin attached. Exercise the real
    # mixin method (the rotation double overrides it) and deny before
    # any read or write.
    db = _GapDB()

    with pytest.raises(PermissionDeniedError):
        ApiTokenMixin.add_api_access_token_scope(
            _RotationManager(db), 11, "cidr", "198.51.100.0/24", actor
        )

    assert db.writes == []


@pytest.mark.parametrize("actor", [None, True, "7", 7.0])
def test_remove_scope_without_genuine_admin_actor_fails_closed(actor):
    # Regression: ``remove_api_access_token_scope`` took no actor at all,
    # so any core caller could delete the last scope rule on an
    # enforce-mode token -- leaving it scopeless and disabling IP
    # enforcement exactly like ``scope_mode="none"`` -- with no
    # authenticated admin attached. Deny before any write.
    db = _GapDB()

    with pytest.raises(PermissionDeniedError):
        _RotationManager(db).remove_api_access_token_scope(11, 22, actor)

    assert db.writes == []


def test_remove_scope_with_genuine_admin_actor_still_works(monkeypatch):
    db = _GapDB()
    monkeypatch.setattr(
        "src.core.auth.managers.api_token._invalidate_api_token_verify_cache",
        lambda: None,
    )

    assert _RotationManager(db).remove_api_access_token_scope(11, 22, 7) is True
    assert len(db.writes) == 1
    assert db.writes[0][0].startswith("DELETE FROM auth_api_access_token_scopes")


def test_new_token_scopes_and_old_revoke_share_one_transaction():
    db = _GapDB()

    result = _rotate(db)

    assert result is not None
    assert db.committed is True and db.rolled_back is False
    writes = [sql for sql, in_txn in db.writes if in_txn]
    assert any(sql.startswith("INSERT INTO auth_api_access_tokens") for sql in writes)
    assert any(
        sql.startswith("INSERT INTO auth_api_access_token_scopes") for sql in writes
    )
    assert any(
        sql.startswith("UPDATE auth_api_access_tokens SET revoked") for sql in writes
    )
    # Every write of the rotation must be inside the single transaction; any
    # autocommit write is the stale-credential / half-rotation gap.
    assert db.writes and all(in_txn for _sql, in_txn in db.writes), db.writes


def test_failed_revoke_rolls_back_new_token_and_scopes():
    db = _GapDB(fail_revoke=True)

    with pytest.raises(RuntimeError, match="token store unavailable"):
        _rotate(db)

    assert db.rolled_back is True
    assert db.committed is False
    assert any(
        sql.startswith("UPDATE auth_api_access_tokens SET revoked") and in_txn
        for sql, in_txn in db.writes
    )
