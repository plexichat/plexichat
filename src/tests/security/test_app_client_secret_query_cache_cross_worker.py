"""A sibling worker's client-secret rotation must not be masked by our query cache.

``OAuth2Flow.exchange_code`` / ``refresh_token`` resolve the client credential
with ``Database.fetch_one`` on ``app_applications.client_secret_hash`` and use
the stored hash directly as the authentication verdict. ``app_applications``
was absent from ``_AUTH_STATE_TABLES``, so that read was served from the
per-instance query-result cache (SQL + params, ~1s TTL, in-process only). A
client-secret rotation (``regenerate_client_secret``) updates the row but only
invalidates a *separate* per-manager app-meta cache; it cannot clear this
worker's private DB query cache. A worker that warmed the old hash before a
sibling worker rotated it kept authenticating the OLD secret until the TTL
expired.

The fix classifies ``app_applications`` as auth state so the authoritative row
is re-read on every verification. The tests force the stale entry in, rotate
through an independent sqlite handle, and assert the dead secret is denied on
the worker that holds the warm cache entry.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from src.core.applications.exceptions import InvalidClientError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

REDIRECT = "https://client.example.test/oauth/callback"
_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

# Exact SQL projection (and whitespace) used by OAuth2Flow.exchange_code /
# refresh_token for the client credential.
_CLIENT_SECRET_SQL = "SELECT id, client_secret_hash FROM app_applications WHERE id = ?"


def _app_with_secret(app_manager, owner_id, name):
    suffix = uuid.uuid4().hex[:10]
    app = app_manager.create_application(
        owner_id=owner_id, name=f"{name}-{suffix}", redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret


def _rotate_secret_remotely(db, app_id, new_hash):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (new_hash, app_id),
        )
        sibling.commit()
    finally:
        sibling.close()


def _read_committed_hash(db, app_id):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT client_secret_hash FROM app_applications WHERE id = ?", (app_id,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_client_secret_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CLIENT_SECRET_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_rotation_is_not_masked_by_warm_query_cache(db, app_manager, test_user):
    app, _ = _app_with_secret(app_manager, test_user.id, "cache-rotate")
    aid = int(app.id)
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CLIENT_SECRET_SQL, (aid,))
    assert warm is not None
    old_hash = warm["client_secret_hash"]
    cache_key = f"one:{_CLIENT_SECRET_SQL}:{(aid,)}"
    # Force in the stale entry an earlier warm read (or a pre-fix worker) left
    # behind. Auth-state reads no longer populate this cache, but a stale entry
    # from before the fix must never be served.
    db._cache_put(cache_key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, "non-vacuity: stale app row must be cached"

    _, new_hash = generate_client_secret()
    assert old_hash != new_hash
    _rotate_secret_remotely(db, aid, new_hash)
    assert _read_committed_hash(db, aid) == new_hash, (
        "rotation must really be committed"
    )

    fresh = db.fetch_one(_CLIENT_SECRET_SQL, (aid,))
    assert fresh["client_secret_hash"] == new_hash, (
        "stale cached client secret survived a remote rotation"
    )


def test_exchange_with_rotated_secret_is_denied_despite_warm_cache(
    db, app_manager, test_user
):
    app, old_secret = _app_with_secret(app_manager, test_user.id, "cache-exchange")
    aid = int(app.id)
    flow = OAuth2Flow(db, _CONFIG)
    code = flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])

    # Warm the client-credential read on this worker, then force the stale entry
    # back in: auth-state reads no longer populate the query cache, but an entry
    # left by a pre-fix worker must never be served.
    warm = db.fetch_one(_CLIENT_SECRET_SQL, (aid,))
    assert warm is not None
    cache_key = f"one:{_CLIENT_SECRET_SQL}:{(aid,)}"
    db._cache_put(cache_key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, "non-vacuity: stale app row must be cached"

    _, new_hash = generate_client_secret()
    _rotate_secret_remotely(db, aid, new_hash)
    assert _read_committed_hash(db, aid) == new_hash, (
        "rotation must really be committed"
    )

    with pytest.raises(InvalidClientError):
        flow.exchange_code(app.id, old_secret, code.code, REDIRECT)
