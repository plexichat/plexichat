"""API-token revocation reads must bypass the per-instance query cache.

``auth_api_access_tokens`` holds the bearer credential and its ``revoked``
flag. The token manager already knows its process-local verify cache cannot see
a peer's revoke, so ``_api_token_verdict_still_authoritative`` re-reads the
``revoked`` flag by primary key on every warm-verdict hit. That re-check went
through ``Database.fetch_one``, whose result cache is private to one Database
instance: a stale ``revoked = 0`` row could not be invalidated by a sibling
worker, so a revoked/rotated API key kept authenticating until the short TTL
expired. Reads touching the table are now classified as auth state and bypass
both the cache lookup and the cache fill. The tests force a stale entry and
commit the revoke through an independent sqlite handle (a sibling worker); no
sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.auth._lazy import _get_auth_manager
from src.core.auth.managers.api_token import _invalidate_api_token_verify_cache
from src.core.database.core.execution import _query_reads_auth_token_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_RECHECK_SQL = "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
_LOOKUP_SQL = "SELECT * FROM auth_api_access_tokens WHERE token_index = ?"
_IP = "203.0.113.10"
_UA = "cache-revocation-agent/1.0"


@pytest.fixture(autouse=True)
def _clear_verify_cache():
    """Isolate the process-local verify cache between tests."""
    _invalidate_api_token_verify_cache()
    yield
    _invalidate_api_token_verify_cache()


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _force_stale(db, sql, params, row):
    """Put a pre-revoke row into this worker's query cache."""
    key = f"one:{sql}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale row must be cached"


def test_auth_token_state_reads_bypass_query_cache():
    assert _query_reads_auth_token_state(_RECHECK_SQL) is True
    assert _query_reads_auth_token_state(_LOOKUP_SQL) is True
    # Scoping controls: other credential state is classified separately.
    assert (
        _query_reads_auth_token_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_auth_token_state("SELECT * FROM webhook_webhooks WHERE id = ?")
        is False
    )


def test_warm_revoked_row_cannot_mask_sibling_revoke(db, auth_manager):
    """The authoritative re-check read is never served from a stale cache row."""
    mgr = _get_auth_manager().get_instance()
    token = mgr.create_api_access_token("cache-row", created_by=1)
    tid = int(token.id)

    _force_stale(db, _RECHECK_SQL, (tid,), {"revoked": 0})
    _remote_write(
        db, "UPDATE auth_api_access_tokens SET revoked = 1 WHERE id = ?", (tid,)
    )
    stored = sqlite3.connect(db.config["path"]).execute(
        _RECHECK_SQL, (tid,)
    ).fetchone()[0]
    assert stored == 1, "the sibling revoke must really be committed"

    assert db.fetch_one(_RECHECK_SQL, (tid,)) == {"revoked": 1}


def test_sibling_revoke_denies_warm_verify_verdict(db, auth_manager):
    """A revoked API key is denied immediately despite a warm positive verdict."""
    mgr = _get_auth_manager().get_instance()
    token = mgr.create_api_access_token("cache-verdict", created_by=1)
    tid = int(token.id)

    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA)
        is True
    )

    _force_stale(db, _RECHECK_SQL, (tid,), {"revoked": 0})
    _remote_write(
        db, "UPDATE auth_api_access_tokens SET revoked = 1 WHERE id = ?", (tid,)
    )
    assert sqlite3.connect(db.config["path"]).execute(
        _RECHECK_SQL, (tid,)
    ).fetchone()[0] == 1

    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA)
        is False
    )
