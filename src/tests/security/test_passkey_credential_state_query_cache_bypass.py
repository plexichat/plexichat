"""Passkey credential reads must bypass the per-instance query cache.

``auth_passkeys`` holds the credential public key and the ``revoked`` flag that
gate ``PasskeyManager.complete_authentication`` (its ``revoked = 0`` predicate
is the authz verdict). ``revoke_passkey`` commits ``revoked = 1`` from sibling
workers and cannot invalidate another instance's private ``Database`` query
cache, so a cached ``revoked = 0`` credential row kept a revoked passkey
authenticating until the short TTL expired. Reads touching the table now bypass
both cache lookup and fill. The test forces a stale entry and commits the
revoke through an independent sqlite handle (a sibling worker); no sleeps or
wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_passkey_credential_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact projection used by PasskeyManager.complete_authentication().
_PASSKEY_SQL = "SELECT * FROM auth_passkeys WHERE credential_id = ? AND revoked = 0"
_USER_ID = 985_014
_PASSKEY_ID = 985_014
_CREDENTIAL_ID = "passkey-cache-cred-985014"


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed_user(db):
    db.execute(
        "INSERT OR REPLACE INTO auth_users "
        "(id, username, password_hash, permissions, created_at, updated_at) "
        "VALUES (?, ?, 'x', '{}', 0, 0)",
        (_USER_ID, f"passkey-cache-owner-{_USER_ID}"),
    )


def _seed_passkey(db, credential_id, passkey_id, revoked):
    db.execute(
        "INSERT OR REPLACE INTO auth_passkeys "
        "(id, user_id, credential_id, credential_public_key, sign_count, "
        "device_name, created_at, revoked) VALUES (?, ?, ?, ?, 0, ?, 0, ?)",
        (
            passkey_id,
            _USER_ID,
            credential_id,
            b"pubkey",
            "cache passkey",
            revoked,
        ),
    )


def _force_stale(db, params, row):
    key = f"one:{_PASSKEY_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale passkey row must be cached"


def test_passkey_credential_state_reads_are_classified():
    assert _query_reads_passkey_credential_state(_PASSKEY_SQL) is True
    assert (
        _query_reads_passkey_credential_state(
            "SELECT revoked FROM auth_passkeys WHERE id = ?"
        )
        is True
    )
    # Scoping controls: near-miss tables and other credential state stay cacheable.
    assert (
        _query_reads_passkey_credential_state(
            "SELECT * FROM auth_passkey_challenges WHERE challenge_id = ?"
        )
        is False
    )
    assert (
        _query_reads_passkey_credential_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_passkey_credential_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )


def test_warm_passkey_row_cannot_mask_sibling_revoke(db):
    """A passkey revoked on a sibling worker fails auth on the next live read."""
    _seed_user(db)
    _seed_passkey(db, _CREDENTIAL_ID, _PASSKEY_ID, 0)
    warm = db.fetch_one(_PASSKEY_SQL, (_CREDENTIAL_ID,))
    assert warm is not None and warm["revoked"] == 0

    # Force a stale entry, then revoke through an independent sqlite handle.
    _force_stale(db, (_CREDENTIAL_ID,), warm)
    _remote_write(
        db,
        "UPDATE auth_passkeys SET revoked = 1 WHERE credential_id = ?",
        (_CREDENTIAL_ID,),
    )
    committed = (
        sqlite3.connect(db.config["path"])
        .execute(
            "SELECT revoked FROM auth_passkeys WHERE credential_id = ?",
            (_CREDENTIAL_ID,),
        )
        .fetchone()[0]
    )
    assert committed == 1, "the sibling revoke must really be committed"

    fresh = db.fetch_one(_PASSKEY_SQL, (_CREDENTIAL_ID,))
    assert fresh is None, "a revoked passkey survived a sibling-worker revoke"


def test_passkey_credential_read_does_not_populate_query_cache(db):
    cred_id = _CREDENTIAL_ID + "-b"
    _seed_user(db)
    _seed_passkey(db, cred_id, _PASSKEY_ID + 1, 0)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_PASSKEY_SQL, (cred_id,))
    key = f"one:{_PASSKEY_SQL}:{(cred_id,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "passkey credential revocation read must never be cached"
        )
