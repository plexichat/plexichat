"""A zero/corrupt feature-grant expiry must not buy a permanent premium tier.

``get_user_tier``/``has_feature`` used ``if expires_at and expires_at < now``.
A falsy-but-corrupt expiry (``0``, ``"0"``, ``""``, or a seconds-vs-ms
mismatch) skipped the expiry gate entirely, so the row's premium tier stayed
active forever. This is the same fail-open class already fixed for 2FA /
admin-OTP / stash share-link expiries, but still live for user tier grants.
Only a genuine ``None`` is the documented "permanent" sentinel.
"""

import time

import pytest

from src.core import features


class _RowDB:
    """Minimal DB double serving one fixed ``user_features`` row."""

    def __init__(self, row):
        self.row = row

    def fetch_one(self, sql, params=()):
        return dict(self.row) if self.row else None

    def execute(self, sql, params=()):
        return None


@pytest.fixture
def _isolated_features():
    old_db = features._db
    old_setup = features._setup_complete
    yield
    features._db = old_db
    features._setup_complete = old_setup
    with features._features_cache_lock:
        features._features_cache.clear()


def _row(expires_at, tier="premium"):
    return {
        "id": 1,
        "user_id": 42,
        "rate_limit_tier": tier,
        "badges": "[]",
        "granted_by": 7,
        "granted_at": int(time.time() * 1000) - 1000,
        "expires_at": expires_at,
        "notes": None,
    }


@pytest.mark.parametrize("bad_expiry", [0, "0", ""])
def test_falsy_corrupt_expiry_does_not_grant_permanent_tier(
    _isolated_features, bad_expiry
):
    features.setup(_RowDB(_row(bad_expiry)))
    assert features.get_user_tier(42) == features.get_default_tier()


def test_future_expiry_still_grants_tier(_isolated_features):
    features.setup(_RowDB(_row(int(time.time() * 1000) + 60_000)))
    assert features.get_user_tier(42) == "premium"


def test_none_expiry_still_grants_permanent_tier(_isolated_features):
    features.setup(_RowDB(_row(None)))
    assert features.get_user_tier(42) == "premium"
