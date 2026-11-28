"""Trusted-device reads must bypass the per-instance query cache.

``auth_devices.trusted`` is a persistent second-factor bypass: a password
login from a trusted fingerprint skips the TOTP challenge and mints a fully
authenticated session. ``untrust_device`` (also password reset / email change
/ 2FA enable) commits ``trusted = 0`` from a sibling worker, whose write cannot
invalidate another Database instance's private query-result cache. A cached
``trusted = 1`` row kept a lost/stolen device trusted here, re-minting 2FA-skip
sessions after the trust had been revoked. Reads touching the table now bypass
both cache lookup and fill. The test forces a stale entry and commits the
untrust through an independent sqlite handle (a sibling worker); no sleeps or
wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_device_trust_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_DEVICE_SQL = "SELECT trusted FROM auth_devices WHERE user_id = ? AND fingerprint = ?"
_USER_ID = 986_014
_DEVICE_ID = 986_014
_FINGERPRINT = "device-trust-cache-fp-986014"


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
        (_USER_ID, f"device-trust-cache-owner-{_USER_ID}"),
    )


def _seed_device(db, trusted, fingerprint=_FINGERPRINT):
    db.execute(
        "INSERT OR REPLACE INTO auth_devices "
        "(id, user_id, fingerprint, trusted, first_seen_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, 0, 0)",
        (_DEVICE_ID, _USER_ID, fingerprint, trusted),
    )


def _force_stale(db, params, row):
    key = f"one:{_DEVICE_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale trusted row must be cached"


def test_device_trust_state_reads_are_classified():
    assert _query_reads_device_trust_state(_DEVICE_SQL) is True
    assert (
        _query_reads_device_trust_state("SELECT * FROM auth_devices WHERE user_id = ?")
        is True
    )
    # Scoping controls: near-miss tables and other credential state stay cacheable.
    assert (
        _query_reads_device_trust_state(
            "SELECT trusted FROM auth_devices_archive WHERE user_id = ?"
        )
        is False
    )
    assert (
        _query_reads_device_trust_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_device_trust_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )


def test_warm_trusted_row_cannot_mask_sibling_untrust(db):
    """A device untrusted on a sibling worker fails the trust check on next read."""
    _seed_user(db)
    _seed_device(db, 1)
    warm = db.fetch_one(_DEVICE_SQL, (_USER_ID, _FINGERPRINT))
    assert warm is not None and warm["trusted"] == 1

    # Force a stale entry, then untrust through an independent sqlite handle.
    _force_stale(db, (_USER_ID, _FINGERPRINT), warm)
    _remote_write(
        db,
        "UPDATE auth_devices SET trusted = 0 WHERE user_id = ? AND fingerprint = ?",
        (_USER_ID, _FINGERPRINT),
    )
    committed = (
        sqlite3.connect(db.config["path"])
        .execute(
            "SELECT trusted FROM auth_devices WHERE user_id = ? AND fingerprint = ?",
            (_USER_ID, _FINGERPRINT),
        )
        .fetchone()[0]
    )
    assert committed == 0, "the sibling untrust must really be committed"

    fresh = db.fetch_one(_DEVICE_SQL, (_USER_ID, _FINGERPRINT))
    assert fresh is not None and fresh["trusted"] == 0, (
        "a stale trusted=1 row masked a sibling-worker untrust"
    )


def test_device_trust_read_does_not_populate_query_cache(db):
    alt_fp = _FINGERPRINT + "-b"
    _seed_user(db)
    _seed_device(db, 1, alt_fp)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_DEVICE_SQL, (_USER_ID, alt_fp))
    key = f"one:{_DEVICE_SQL}:{(_USER_ID, alt_fp)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "device trust revocation read must never be cached"
        )
