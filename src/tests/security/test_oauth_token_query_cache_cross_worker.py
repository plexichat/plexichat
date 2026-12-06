"""A sibling worker's OAuth token revoke must not be masked by our query cache.

``OAuth2Flow.verify_access_token`` resolves the bearer with ``Database.fetch_one``
on ``app_oauth_tokens``. That table carries credential/revocation state but was
absent from ``_AUTH_STATE_TABLES``, so the read was served from the per-instance
query-result cache (~1s TTL), which has no cross-worker invalidation. The row's
``revoked`` flag was used directly as the authentication verdict, while the
verifier's fresh authoritative re-check covered only the owner's account state
(``_require_code_owner_active``) and never re-read ``revoked`` (or the token's
client-application binding). A revoke committed by a sibling worker -- admin
lock, password change/reset, client-secret rotation or ``revoke_token`` -- could
not clear this worker's private cache, so a warm ``revoked = 0`` verdict kept the
dead bearer authenticating for the rest of the TTL.

The fix classifies ``app_oauth_tokens`` as auth state so the row is re-read from
the authoritative database on every verification. The tests force the stale
entry in, revoke through an independent sqlite handle, and assert the dead token
is denied on the worker that holds the warm cache entry.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from src.core.applications.exceptions import TokenRevokedError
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

# Exact SQL projection (and whitespace) used by OAuth2Flow.verify_access_token.
_VERIFY_SQL = (
    "SELECT id, application_id, user_id, access_token_hash, scopes,\n"
    "                      expires_at, revoked\n"
    "               FROM app_oauth_tokens WHERE id = ?"
)


def _flow(db):
    return OAuth2Flow(db, _CONFIG)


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


def _mint_token(flow, app, secret, user_id):
    code = flow.create_authorization_code(app.id, user_id, REDIRECT, ["identify"])
    return flow.exchange_code(app.id, secret, code.code, REDIRECT)


def test_oauth_token_verification_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_VERIFY_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert _query_reads_auth_state("SELECT id FROM app_commands WHERE id = ?") is False


def test_sibling_revoke_is_not_masked_by_warm_query_cache(
    db, auth_manager, app_manager, test_user
):
    app, secret = _app_with_secret(app_manager, test_user.id, "cache-revoke")
    flow = _flow(db)
    token = _mint_token(flow, app, secret, test_user.id)
    tid = int(token.id)

    # Non-vacuity: the bearer authenticates while the row is live.
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

    # Force in the stale entry a warm read (or a pre-fix worker) left in this
    # worker's per-instance cache. The owner re-check is fresh, but the verdict's
    # revoked flag is read from this cached row.
    row = db.fetch_one(_VERIFY_SQL, (tid,))
    assert row is not None and not row["revoked"]
    cache_key = f"one:{_VERIFY_SQL}:{(tid,)}"
    db._cache_put(cache_key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, (
            "non-vacuity: stale token row must be cached"
        )

    # Sibling worker commits the credential revoke through its own connection.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute("UPDATE app_oauth_tokens SET revoked = 1 WHERE id = ?", (tid,))
        sibling.commit()
    finally:
        sibling.close()

    conn = sqlite3.connect(db.config["path"])
    try:
        assert (
            conn.execute(
                "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (tid,)
            ).fetchone()[0]
            == 1
        ), "revoke must really be committed"
    finally:
        conn.close()

    with pytest.raises(TokenRevokedError):
        flow.verify_access_token(token.access_token)
