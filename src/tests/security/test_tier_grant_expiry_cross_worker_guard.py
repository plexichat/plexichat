"""Tier-grant expiry must be re-read on a warm user-features cache hit.

``get_user_features`` memoizes *permanent* feature rows (expires_at is NULL)
in a process-local LRU. ``set_user_features`` can set/shorten/clear that
expiry from a peer worker; the mutation invalidates only the peer's own
memo and cannot evict this worker's warm entry. The use-time decisions
(``get_user_tier`` / ``has_feature``) then compared the stale cached
``expires_at`` (None = permanent), so an already-expired premium grant kept
granting premium rate limits for the whole memo TTL.

Run with::

    pytest -n 0 src/tests/security/test_tier_grant_expiry_cross_worker_guard.py
"""

from __future__ import annotations

import time

import pytest

from src.core import features

pytestmark = [pytest.mark.security]


class _FakeDB:
    """Minimal DB double that counts authoritative-expiry re-reads."""

    def __init__(self, rows):
        self.rows = rows
        self.expiry_reads = 0

    def fetch_one(self, sql, params=()):
        if "SELECT expires_at FROM user_features" in sql:
            self.expiry_reads += 1
        return self.rows.get(params[0])

    def execute(self, sql, params=()):
        return None


@pytest.fixture
def isolated_cache(monkeypatch):
    old_db = features._db
    old_setup = features._setup_complete
    monkeypatch.setattr(features, "_FEATURES_CACHE_TTL", 60.0)
    with features._features_cache_lock:
        features._features_cache.clear()
    yield
    with features._features_cache_lock:
        features._features_cache.clear()
    features._db = old_db
    features._setup_complete = old_setup


def _row(uid, tier="premium", expires_at=None):
    return {
        "id": uid,
        "user_id": uid,
        "rate_limit_tier": tier,
        "badges": "[]",
        "granted_by": None,
        "granted_at": 0,
        "expires_at": expires_at,
        "notes": None,
    }


def test_peer_shortened_expiry_denies_warm_premium_grant(isolated_cache):
    """A peer's past expiry must not be masked by our cached None expiry."""
    uid = 42
    db = _FakeDB({uid: _row(uid)})
    features.setup(db)

    assert features.get_user_tier(uid) == "premium"
    hits = features.get_features_cache_stats()["hits"]
    assert features.get_user_tier(uid) == "premium"
    assert features.get_features_cache_stats()["hits"] > hits, "memo must be warm"

    # Peer worker writes a past expiry straight to the shared DB. It clears
    # its own memo; ours still holds the permanent (expires_at=None) row.
    db.rows[uid] = _row(uid, expires_at=int(time.time() * 1000) - 60_000)
    with features._features_cache_lock:
        assert any(k[1] == uid for k in features._features_cache)

    assert features.get_user_tier(uid) == "standard", (
        "expired tier grant was replayed from a cached timestamp"
    )


def test_live_expiry_survives_authoritative_recheck(isolated_cache):
    """Non-vacuity: a still-live grant is not denied by the re-check."""
    uid = 43
    db = _FakeDB({uid: _row(uid, expires_at=int(time.time() * 1000) + 600_000)})
    features.setup(db)
    assert features.get_user_tier(uid) == "premium"
    assert features.get_user_tier(uid) == "premium"
