"""SEC-201: a credential rotation must claim the verified snapshot before it
mints a successor row.

``rotate_api_access_token`` reads the live token row (the authority snapshot),
then revokes it and inserts a replacement. When the revoke did not re-assert
the verified values and did not check its row count, two concurrent rotations
both minted a successor: the loser's revoke silently matched no row, yet the
loser still returned a live orphan credential to its caller. These tests drive
that interleaving on an in-memory SQLite database and pin the fail-closed
handling of zero/unknown/boolean row counts.
"""

from __future__ import annotations

import sqlite3

import pytest

pytestmark = [pytest.mark.auth, pytest.mark.security]

_CLAIM_SQL = "UPDATE auth_api_access_tokens SET revoked = 1"
_NO_OVERRIDE = object()
_PEER_SUCCESSOR_ID = 987654321001
_PEER_SUCCESSOR_NAME = "sec201-peer-successor"


class _CursorProxy:
    """Execute the real SQL but report a hostile ``rowcount``."""

    def __init__(self, inner, rowcount):
        self._inner = inner
        self.rowcount = rowcount

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _peer_worker_wins(db, token_id):
    """Commit a competing rotation from a separate SQLite connection.

    The rotation under test holds a transaction open while its claim is
    intercepted. Replaying the peer on that same connection would make the
    peer's successor disappear along with our rollback, so the test would be
    vacuous. A real competitor has its own connection: its committed row must
    survive our loser's rollback.
    """
    peer = sqlite3.connect(db.config["path"], timeout=30)
    try:
        peer.execute("PRAGMA busy_timeout=30000")
        peer.execute(
            "UPDATE auth_api_access_tokens SET revoked = 1 "
            "WHERE id = ? AND revoked = 0",
            (token_id,),
        )
        peer.execute(
            "INSERT INTO auth_api_access_tokens "
            "(id, name, description, token_index, token_encrypted, "
            "created_by, created_at, expires_at, scope_mode) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _PEER_SUCCESSOR_ID,
                _PEER_SUCCESSOR_NAME,
                None,
                "sec201-peer-blind-index",
                "sec201-peer-secret",
                9,
                1,
                None,
                "none",
            ),
        )
        peer.commit()
    finally:
        peer.close()


def _intercept_claim(monkeypatch, db, *, rowcount=_NO_OVERRIDE):
    real_execute = db.execute
    seen = {"n": 0}

    def execute(sql, params=()):
        if isinstance(sql, str) and sql.startswith(_CLAIM_SQL) and "token_index" in sql:
            seen["n"] += 1
            cursor = real_execute(sql, params)
            if rowcount is not _NO_OVERRIDE:
                return _CursorProxy(cursor, rowcount)
            return cursor
        return real_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)
    return seen


def _intercept_transaction_start(monkeypatch, db, token_id):
    """Commit the peer rotation between our snapshot read and our claim.

    SQLite transactions open with ``BEGIN IMMEDIATE`` (the write lock is taken
    at BEGIN so ``busy_timeout`` applies), so a peer can no longer write while
    our claim transaction is open -- injecting at the claim deadlocks on the
    write lock. The reachable race is: we read the authority snapshot, the peer
    rotates and commits, then our guarded claim lands on the already-revoked
    row.
    """
    real_begin = db.begin_transaction
    fired = {"n": 0}

    def begin_transaction():
        if fired["n"] == 0:
            fired["n"] += 1
            _peer_worker_wins(db, token_id)
        return real_begin()

    monkeypatch.setattr(db, "begin_transaction", begin_transaction)
    return fired


def _manager_db(auth_manager):
    """The DB instance actually held by the AuthManager (not the fixture's)."""
    return auth_manager._get_manager()._db


def test_rotation_losing_race_is_denied_without_orphan_successor(
    auth_manager, db, monkeypatch
):
    token = auth_manager.create_api_access_token("sec201-race", created_by=1)
    mgr_db = _manager_db(auth_manager)
    peer = _intercept_transaction_start(monkeypatch, mgr_db, token.id)
    seen = _intercept_claim(monkeypatch, mgr_db)

    rotated = auth_manager.rotate_api_access_token(token.id, rotated_by=2)

    assert peer["n"] == 1, "the peer must win before the guarded claim"
    assert seen["n"] == 1, "the guarded claim must actually be exercised"
    assert rotated is None, "the loser must be denied, not handed an orphan"
    assert mgr_db.fetch_all(
        "SELECT id FROM auth_api_access_tokens WHERE name = ?",
        (_PEER_SUCCESSOR_NAME,),
    ), "the winning peer's successor must exist (non-vacuity)"
    assert (
        mgr_db.fetch_all("SELECT id FROM auth_api_access_tokens WHERE created_by = 2")
        == []
    ), "the losing rotation minted a successor credential"


@pytest.mark.parametrize("reported", [None, True])
def test_unknown_or_bool_rowcount_denies_rotation(
    auth_manager, db, monkeypatch, reported
):
    token = auth_manager.create_api_access_token("sec201-rowcount", created_by=1)
    mgr_db = _manager_db(auth_manager)
    seen = _intercept_claim(monkeypatch, mgr_db, rowcount=reported)

    rotated = auth_manager.rotate_api_access_token(token.id, rotated_by=2)

    assert seen["n"] == 1
    assert rotated is None, f"rowcount={reported!r} must not count as a claim"
    assert (
        mgr_db.fetch_all("SELECT id FROM auth_api_access_tokens WHERE created_by = 2")
        == []
    ), "no successor may be minted on an untrustworthy row count"


def test_uncontested_rotation_still_mints_one_successor(auth_manager, db):
    """Non-vacuity: a normal rotation is unaffected by the new claim."""
    token = auth_manager.create_api_access_token("sec201-normal", created_by=1)
    rotated = auth_manager.rotate_api_access_token(token.id, rotated_by=2)

    assert rotated is not None
    assert rotated.id != token.id
    old = auth_manager.get_api_access_token(token.id)
    assert old.revoked is True
