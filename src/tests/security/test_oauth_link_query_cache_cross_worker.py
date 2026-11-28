"""A sibling worker's OAuth-link retirement must not be masked by our query cache.

``OAuthMixin.oauth_login`` reads the provider/external-id -> user link with
``fetch_one`` and uses it directly as the identity to mint a session.  That
read used to be served from ``Database``'s *per-instance* query-result cache
(SQL + params, ~1s TTL, in-process only).  ``update_user`` treats a recovery
address change as a credential transition and DELETEs the link so the
old-inbox attacker cannot get back in -- but that write, committed by a sibling
worker / another DB handle, cannot invalidate this worker's private cache.

A worker that warmed the link row before the remote unlink kept authenticating
the attacker as the victim until the TTL expired.  The fix classifies
``auth_external_accounts`` as auth state so the authoritative row is re-read on
every call.  The tests force the stale entry in, unlink from an independent
sqlite handle, and assert the dead link is not resurrected.
"""

from __future__ import annotations

import sqlite3
import uuid

import pytest

from src.core.auth.models import AuthStatus
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_LINK_SQL = (
    "SELECT user_id FROM auth_external_accounts WHERE provider = ? AND external_id = ?"
)


def _register(auth_manager, label):
    suffix = uuid.uuid4().hex[:10]
    email = f"{label}_{suffix}@test.local"
    user = auth_manager.register(
        username=f"{label}_{suffix}", email=email, password="TestPass123!"
    )
    return user, email


def test_oauth_link_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_LINK_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_remote_unlink_is_not_masked_by_warm_query_cache(db, auth_manager):
    victim, _ = _register(auth_manager, "cache_direct")
    external_id = f"attacker-{uuid.uuid4().hex[:12]}"
    params = ("google", external_id)
    db.execute(
        "INSERT INTO auth_external_accounts "
        "(id, user_id, provider, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
        (900000001, victim.id, "google", external_id, 1),
    )
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_LINK_SQL, params)
    assert warm is not None and warm["user_id"] == victim.id
    cache_key = f"one:{_LINK_SQL}:{params}"
    # Force in the stale entry an earlier warm read (or a pre-fix worker) left
    # behind. Auth-state reads no longer populate this cache, but an entry may
    # still be present from before the fix; it must never be served.
    db._cache_put(cache_key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, (
            "non-vacuity: stale link row must be cached"
        )

    # Sibling worker commits the credential-transition DELETE via its own handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "DELETE FROM auth_external_accounts WHERE provider = ? AND external_id = ?",
            params,
        )
        sibling.commit()
    finally:
        sibling.close()

    conn = sqlite3.connect(db.config["path"])
    try:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM auth_external_accounts WHERE external_id = ?",
                (external_id,),
            ).fetchone()[0]
            == 0
        ), "unlink must really be committed"
    finally:
        conn.close()

    fresh = db.fetch_one(_LINK_SQL, params)
    assert fresh is None, "stale cached OAuth link survived a remote unlink"


def test_oauth_login_after_remote_unlink_does_not_resurrect_victim(db, auth_manager):
    victim, old_email = _register(auth_manager, "cache_victim")
    external_id = f"attacker-{uuid.uuid4().hex[:12]}"
    first = auth_manager.oauth_login(
        provider="google",
        external_id=external_id,
        email=old_email,
        email_verified=True,
    )
    assert first.status == AuthStatus.SUCCESS
    assert first.user.id == victim.id, "attacker link reaches victim before unlink"

    # Force in the stale entry an earlier warm read left in this worker's
    # per-instance cache. A remote unlink has no way to invalidate it.
    params = ("google", external_id)
    link_row = db.fetch_one(_LINK_SQL, params)
    assert link_row is not None and link_row["user_id"] == victim.id
    cache_key = f"one:{_LINK_SQL}:{params}"
    db._cache_put(cache_key, dict(link_row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, (
            "non-vacuity: stale link row must be cached"
        )

    # Remote credential transition retires the link through a sibling handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "DELETE FROM auth_external_accounts WHERE user_id = ?", (victim.id,)
        )
        sibling.commit()
    finally:
        sibling.close()

    second = auth_manager.oauth_login(
        provider="google",
        external_id=external_id,
        email=f"unrelated_{uuid.uuid4().hex[:12]}@test.local",
        email_verified=False,
    )
    assert second.status == AuthStatus.SUCCESS
    assert second.user.id != victim.id, (
        "stale cached OAuth link resurrected the victim after a remote unlink"
    )
