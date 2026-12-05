"""PERF-ZA133: an identical admin feature-config re-save must be a no-op.

``set_user_features`` used to unconditionally rewrite the ``user_features``
row (bumping ``granted_by`` / ``granted_at``) and evict the cached GET for that
user on every admin save, even when tier, expiry and notes were unchanged. The
next tier or rate-limit check then re-read the row and rebuilt the cache. These
tests bound that repeated-identical persist / cache-recompute work.

Assertions are scalar: SQL statement counts, cache-hit counters, and stored
column values.
"""

from unittest.mock import patch

import pytest

from src.core import features


@pytest.fixture
def isolated_features_cache():
    with features._features_cache_lock:
        features._features_cache.clear()
    yield
    with features._features_cache_lock:
        features._features_cache.clear()


def _count_feature_sql(db):
    """Record feature-row writes while leaving all database behavior intact."""
    real_execute = db.execute
    statements = []

    def counting(sql, params=()):
        head = " ".join(str(sql).split())[:40]
        if "UPDATE user_features" in sql:
            statements.append(("UPDATE", head, tuple(params)))
        elif "INSERT INTO user_features" in sql:
            statements.append(("INSERT", head, tuple(params)))
        return real_execute(sql, params)

    return patch.object(db, "execute", side_effect=counting), statements


def _track_invalidation():
    calls = []
    real_invalidate = features._invalidate_user_features_cache

    def spy(user_id):
        calls.append(user_id)
        return real_invalidate(user_id)

    return patch.object(
        features, "_invalidate_user_features_cache", side_effect=spy
    ), calls


def test_unchanged_feature_save_skips_row_write(db, test_user, isolated_features_cache):
    features.setup(db)
    first = features.set_user_features(
        test_user.id, admin_id=1, rate_limit_tier="alpha", notes="reviewed"
    )
    original_granted_at = first.granted_at

    patcher, statements = _count_feature_sql(db)
    with patcher:
        after = features.set_user_features(
            test_user.id, admin_id=2, rate_limit_tier="alpha", notes="reviewed"
        )

    assert statements == [], "unchanged re-save must not rewrite the row"
    assert after.granted_at == original_granted_at
    assert after.granted_by == 1
    assert after.rate_limit_tier == "alpha"
    assert after.notes == "reviewed"


def test_unchanged_feature_save_does_not_evict_cache(
    db, test_user, isolated_features_cache
):
    features.setup(db)
    features.set_user_features(test_user.id, admin_id=1, rate_limit_tier="alpha")

    # Warm the memoized verdict. A no-op re-save must leave it warm so the next
    # tier/rate-limit check is still a cache hit instead of a DB round trip.
    features.get_user_features(test_user.id)
    with features._features_cache_lock:
        assert any(key[1] == test_user.id for key in features._features_cache)
    hits_before = features.get_features_cache_stats()["hits"]

    inv_patcher, invalidations = _track_invalidation()
    with inv_patcher:
        features.set_user_features(test_user.id, admin_id=1, rate_limit_tier="alpha")
    assert invalidations == [], "unchanged re-save must not invalidate the cache"

    features.get_user_features(test_user.id)
    assert features.get_features_cache_stats()["hits"] > hits_before


def test_all_none_re_save_of_existing_row_is_noop(
    db, test_user, isolated_features_cache
):
    """An admin touch with no changed fields must not rewrite or evict."""
    features.setup(db)
    first = features.set_user_features(
        test_user.id, admin_id=1, rate_limit_tier="alpha"
    )

    patcher, statements = _count_feature_sql(db)
    inv_patcher, invalidations = _track_invalidation()
    with patcher, inv_patcher:
        after = features.set_user_features(test_user.id, admin_id=2)

    assert statements == [], "fieldless re-save must not rewrite the row"
    assert invalidations == []
    assert after.granted_at == first.granted_at
    assert after.granted_by == 1


def test_changed_feature_save_writes_once_and_invalidates(
    db, test_user, isolated_features_cache
):
    """Non-vacuity: a real change still writes once and evicts exactly once."""
    features.setup(db)
    first = features.set_user_features(
        test_user.id, admin_id=1, rate_limit_tier="alpha"
    )

    patcher, statements = _count_feature_sql(db)
    inv_patcher, invalidations = _track_invalidation()
    with patcher, inv_patcher:
        after = features.set_user_features(
            test_user.id, admin_id=2, rate_limit_tier="premium"
        )

    updates = [s for s in statements if s[0] == "UPDATE"]
    assert len(updates) == 1
    assert "premium" in updates[0][2]
    assert invalidations == [test_user.id]
    assert after.rate_limit_tier == "premium"
    assert after.granted_by == 2
    assert after.granted_at >= first.granted_at


def test_new_feature_row_still_inserted(db, test_user, isolated_features_cache):
    features.setup(db)
    patcher, statements = _count_feature_sql(db)
    with patcher:
        result = features.set_user_features(
            test_user.id, admin_id=1, rate_limit_tier="alpha"
        )
    inserts = [s for s in statements if s[0] == "INSERT"]
    assert len(inserts) == 1
    assert result.rate_limit_tier == "alpha"
