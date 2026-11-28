"""Webhook credential reads must bypass the per-instance query cache.

``webhook_webhooks`` holds the inbound bearer-token hash and the Ed25519
signing keypair. Database.fetch_one/fetch_all memoize SELECTs in a cache that
is private to one Database instance, with no cross-worker invalidation. A
worker that read the row before a sibling worker regenerated the token kept
serving the old hash until the TTL expired, so the retired token stayed valid.
This test forces a stale cache entry, commits the rotation through an
independent sqlite handle (a sibling worker), and asserts the retired token is
rejected immediately. No sleeps or wall-clock timing are involved.
"""

import base64
import hashlib
import sqlite3

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.core.database.core.execution import _query_reads_webhook_credentials
from src.core.webhooks.canonical import canonical_payload_bytes
from src.core.webhooks.manager.constants import (
    SIGNATURE_HEADER,
    SIGNATURE_TIMESTAMP_HEADER,
    SIGNATURE_VERSION,
)
from src.core.webhooks.exceptions import InvalidWebhookTokenError

pytestmark = [pytest.mark.unit, pytest.mark.security]

_TOKEN_SQL = "SELECT * FROM webhook_webhooks WHERE id = ?"
_KEY_SQL = "SELECT signing_key_public FROM webhook_webhooks WHERE id = ?"


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _force_stale(db, sql, params, row):
    """Put a pre-rotation row into this worker's query cache."""
    key = f"one:{sql}:{(params,)}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale row must be cached"


def test_webhook_credential_reads_bypass_query_cache():
    assert _query_reads_webhook_credentials(_TOKEN_SQL) is True
    assert _query_reads_webhook_credentials(_KEY_SQL) is True
    # Control: the classification stays scoped to webhook credential state.
    assert (
        _query_reads_webhook_credentials("SELECT id FROM auth_users WHERE id = ?")
        is False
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
    assert fresh == new_hash, "the sibling rotation must really be committed"

    with pytest.raises(InvalidWebhookTokenError):
        manager.get_webhook_by_token(old_token)


def test_sibling_deletion_not_masked_by_warm_cache(webhook_with_token, modules):
    setup = webhook_with_token
    db = modules._db
    manager = setup["webhooks"]
    wid = int(setup["webhook"].id)
    token = setup["token"]

    warm = db.fetch_one(_TOKEN_SQL, (wid,))
    assert warm is not None
    _force_stale(db, _TOKEN_SQL, (wid,), warm)

    _remote_write(db, "DELETE FROM webhook_webhooks WHERE id = ?", (wid,))
    remaining = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT COUNT(*) FROM webhook_webhooks WHERE id = ?", (wid,))
        .fetchone()[0]
    )
    assert remaining == 0, "the sibling deletion must really be committed"

    with pytest.raises(InvalidWebhookTokenError):
        manager.get_webhook_by_token(token)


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

    old_public = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT signing_key_public FROM webhook_webhooks WHERE id = ?", (wid,))
        .fetchone()[0]
    )
    old_public = (
        old_public if isinstance(old_public, bytes) else base64.b64decode(old_public)
    )
    signed_data = f"{SIGNATURE_VERSION}.{ts}.".encode(
        "utf-8"
    ) + canonical_payload_bytes(payload)
    try:
        Ed25519PublicKey.from_public_bytes(old_public).verify(
            base64.b64decode(sig), signed_data
        )
    except InvalidSignature:
        pytest.fail("signature must genuinely be valid under the old key")

    warm = db.fetch_one(_KEY_SQL, (wid,))
    assert warm is not None
    _force_stale(db, _KEY_SQL, (wid,), warm)

    _, new_public = __import__(
        "src.utils.encryption", fromlist=["generate_key_pair"]
    ).generate_key_pair()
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
    assert fresh == new_public, "the sibling rotation must really be committed"

    assert manager.verify_payload(wid, payload, sig, ts, int(ts)) is False
