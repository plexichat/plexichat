"""OAuth token verification reads must bypass the per-instance query cache.

``app_oauth_tokens`` carries the OAuth access/refresh bearer hashes and the
``revoked`` flag. ``OAuth2Flow.verify_access_token`` uses that flag directly as
the authentication verdict. The lookup went through ``Database.fetch_one``,
whose result cache is private to one Database instance and has no cross-worker
invalidation: a sibling worker's revoke (password change/reset, admin lock,
client-secret rotation, or ``revoke_token``) could not clear a warm
``revoked = 0`` row, so a dead bearer kept authenticating until the short TTL
expired. Reads touching the table are now classified as auth state and bypass
both the cache lookup and the cache fill. The tests force a stale entry in and
commit the revoke through an independent sqlite handle (a sibling worker); no
sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.applications.exceptions import TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.core.database.core.execution import _query_reads_oauth_token_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

REDIRECT = "https://client.example.test/oauth/callback"
_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

# Exact SQL projection (and whitespace) used by OAuth2Flow.verify_access_token.
_VERIFY_SQL = (
    "SELECT id, application_id, user_id, access_token_hash, scopes,\n"
    "                      expires_at, revoked\n"
    "               FROM app_oauth_tokens WHERE id = ?"
)


def _flow(db):
    return OAuth2Flow(db, _CONFIG)


def _app_with_secret(app_manager, owner_id, name):
    app = app_manager.create_application(
        owner_id=owner_id, name=name, redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret


def _mint_token(flow, app, secret, user_id):
    code = flow.create_authorization_code(app.id, user_id, REDIRECT, ["identify"])
    return flow.exchange_code(app.id, secret, code.code, REDIRECT)


def _remote_revoke(db, token_id):
    """Commit the revoke through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(
            "UPDATE app_oauth_tokens SET revoked = 1 WHERE id = ?", (token_id,)
        )
        conn.commit()
    finally:
        conn.close()


def _committed_revoked(db, token_id):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_id,)
        ).fetchone()[0]
    finally:
        conn.close()


def _force_stale(db, token_id):
    row = db.fetch_one(_VERIFY_SQL, (token_id,))
    assert row is not None and not row["revoked"]
    key = f"one:{_VERIFY_SQL}:{(token_id,)}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale token row must be cached"


def test_oauth_token_state_read_is_classified():
    assert _query_reads_oauth_token_state(_VERIFY_SQL) is True
    assert (
        _query_reads_oauth_token_state(
            "SELECT refresh_token_hash FROM app_oauth_tokens WHERE id = ?"
        )
        is True
    )
    # Scoping controls: unrelated tables and near-miss names stay cacheable.
    assert (
        _query_reads_oauth_token_state("SELECT id FROM app_applications WHERE id = ?")
        is False
    )
    assert (
        _query_reads_oauth_token_state(
            "SELECT id FROM app_oauth_tokens_archive WHERE id = ?"
        )
        is False
    )


def test_sibling_revoke_denies_warm_oauth_verdict(
    db, app_manager, test_user
):
    """A revoked access token is denied despite a warm ``revoked = 0`` row."""
    app, secret = _app_with_secret(app_manager, test_user.id, "cache-revoke")
    flow = _flow(db)
    token = _mint_token(flow, app, secret, test_user.id)
    tid = int(token.id)

    # Non-vacuity: the bearer authenticates while the row is live.
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

    _force_stale(db, tid)
    _remote_revoke(db, tid)
    assert _committed_revoked(db, tid) == 1, "the sibling revoke must be committed"

    with pytest.raises(TokenRevokedError):
        flow.verify_access_token(token.access_token)


def test_oauth_token_read_does_not_populate_query_cache(
    db, app_manager, test_user
):
    app, secret = _app_with_secret(app_manager, test_user.id, "cache-nofill")
    flow = _flow(db)
    token = _mint_token(flow, app, secret, test_user.id)
    tid = int(token.id)

    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_VERIFY_SQL, (tid,))
    key = f"one:{_VERIFY_SQL}:{(tid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "OAuth token credential read must never be cached"
        )
