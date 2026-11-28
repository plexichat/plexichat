"""A sibling worker's webhook credential rotation must not be masked by our cache.

``webhook_webhooks`` carries credential state (``token_hash`` and the Ed25519
signing keypair). The verifiers read that row with ``Database.fetch_one`` and
use the stored hash/key directly as the authentication verdict. The row was
absent from ``_AUTH_STATE_TABLES``, so both reads were served from the
per-instance query-result cache (SQL + params, short TTL, in-process only). A
``rotate_signing_key`` / ``regenerate_token`` on a sibling worker updates the
row but cannot clear THIS worker's private DB query cache. A worker that warmed
the old key/hash before the sibling rotation kept accepting old-signature
deliveries (and the old webhook token) until the TTL expired.

The fix classifies ``webhook_webhooks`` as auth state so the authoritative row
is re-read on every verification. The tests force a stale entry in, rotate
through an independent sqlite handle, and assert the retired credential is
denied on the worker that holds the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_auth_state
from src.core.webhooks.manager.constants import (
    SIGNATURE_HEADER,
    SIGNATURE_TIMESTAMP_HEADER,
)
from src.core.webhooks.exceptions import InvalidWebhookTokenError

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_PUBLIC_KEY_SQL = "SELECT signing_key_public FROM webhook_webhooks WHERE id = ?"
_TOKEN_SQL = "SELECT * FROM webhook_webhooks WHERE id = ?"


def _remote_write(db, query, params):
    """Commit a write through an independent handle (a sibling worker)."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _force_stale(db, sql, params, row):
    cache_key = f"one:{sql}:{(params,)}"
    db._cache_put(cache_key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, "non-vacuity: stale row must be cached"


def test_webhook_credential_reads_are_classified_as_auth_state():
    assert _query_reads_auth_state(_PUBLIC_KEY_SQL) is True
    assert _query_reads_auth_state(_TOKEN_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_signing_key_rotation_not_masked_by_warm_cache(
    webhook_with_token, modules
):
    setup = webhook_with_token
    db = modules._db
    manager = setup["webhooks"]
    wid = int(setup["webhook"].id)

    payload = {"event": "cache-rotation-old-key"}
    headers = manager.sign_payload(wid, payload)
    sig = headers[SIGNATURE_HEADER]
    ts = headers[SIGNATURE_TIMESTAMP_HEADER]

    # Warm the public-key read on this worker, then force the stale entry back
    # in (auth-state reads no longer populate the cache, but an entry left by a
    # pre-fix worker must never be served).
    warm = db.fetch_one(_PUBLIC_KEY_SQL, (wid,))
    assert warm is not None
    _force_stale(db, _PUBLIC_KEY_SQL, (wid,), warm)

    # Rotate the signing key from a sibling worker (independent sqlite handle).
    from src.utils.encryption import generate_key_pair
    import base64

    _, new_public = generate_key_pair()
    _remote_write(
        db,
        "UPDATE webhook_webhooks SET signing_key_public = ? WHERE id = ?",
        (new_public, wid),
    )
    fresh = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT signing_key_public FROM webhook_webhooks WHERE id = ?", (wid,))
        .fetchone()[0]
    )
    assert fresh == new_public, "rotation must really be committed"

    # The signature made with the retired key must now be denied even though
    # this worker still holds the warm pre-rotation public key in its cache.
    assert manager.verify_payload(wid, payload, sig, ts, int(ts)) is False, (
        "cached pre-rotation signing key kept an old-signature delivery valid"
    )


def test_sibling_token_regeneration_not_masked_by_warm_cache(
    webhook_with_token, modules
):
    setup = webhook_with_token
    db = modules._db
    manager = setup["webhooks"]
    wid = int(setup["webhook"].id)
    old_token = setup["token"]

    warm = db.fetch_one(_TOKEN_SQL, (wid,))
    assert warm is not None
    _force_stale(db, _TOKEN_SQL, (wid,), warm)

    import hashlib

    new_hash = hashlib.sha256(b"a-brand-new-webhook-token-secret").hexdigest()
    _remote_write(
        db,
        "UPDATE webhook_webhooks SET token_hash = ? WHERE id = ?",
        (new_hash, wid),
    )
    fresh = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT token_hash FROM webhook_webhooks WHERE id = ?", (wid,))
        .fetchone()[0]
    )
    assert fresh == new_hash, "rotation must really be committed"

    with pytest.raises(InvalidWebhookTokenError):
        manager.get_webhook_by_token(old_token)
