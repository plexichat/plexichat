"""Regression: USER-mention existence checks in validation are batched.

Before the fix, ``validate_mentions`` called ``_user_exists`` once per USER
mention -- one auth/DB round trip per mentioned recipient, repeated for a
user named twice in the same message. The distinct target set is now resolved
first: one scalar call for a single target, one bounded ``IN`` batch for
several, with an exact per-mention fallback on any backend failure. All
assertions are scalar/attribute only.
"""

import pytest

from src.core.notifications.manager.mention_validator import MentionValidationMixin
from src.core.notifications.models import Mention, MentionType


def _user_mentions(*ids):
    return [
        Mention(
            mention_type=MentionType.USER,
            target_id=uid,
            raw_text=f"<@{uid}>",
            start_pos=0,
            end_pos=len(f"<@{uid}>"),
        )
        for uid in ids
    ]


class _UserDB:
    """Counts bulk ``auth_users`` lookups and serves their results."""

    def __init__(self, existing, fail=False):
        self.existing = set(existing)
        self.fail = fail
        self.bulk_calls = []

    def fetch_all(self, sql, params=()):
        s = " ".join(sql.split())
        assert "FROM auth_users" in s and " IN (" in s
        self.bulk_calls.append(tuple(params))
        if self.fail:
            raise RuntimeError("stub DB has no set-based existence query")
        return [{"id": uid} for uid in params if uid in self.existing]

    def fetch_one(self, sql, params=()):
        return None


class _Auth:
    """Auth module exposing only a counting bulk resolver."""

    def __init__(self, existing):
        self.existing = set(existing)
        self.calls = []

    def get_users_bulk(self, ids):
        self.calls.append(tuple(ids))
        return {uid: object() for uid in ids if uid in self.existing}


class _Harness(MentionValidationMixin):
    def __init__(self, db, auth=None):
        self._db = db
        self._auth = auth
        self._servers = None
        self.per_user_calls = []

    def _user_exists(self, user_id):
        self.per_user_calls.append(user_id)
        return user_id in self._db.existing


@pytest.mark.notifications
def test_distinct_user_mentions_resolve_in_one_bounded_batch():
    ids = [2000 + i for i in range(5)]
    db = _UserDB(ids)
    h = _Harness(db)
    result = h.validate_mentions(1, _user_mentions(*ids))

    assert len(result) == 5
    assert all(m.valid for m in result)
    assert db.bulk_calls == [tuple(ids)]
    assert h.per_user_calls == []


@pytest.mark.notifications
def test_duplicate_mentions_of_one_user_cost_one_scalar_lookup():
    db = _UserDB([77])
    h = _Harness(db)
    result = h.validate_mentions(1, _user_mentions(77, 77, 77))

    assert len(result) == 3
    assert all(m.valid for m in result)
    assert h.per_user_calls == [77]
    assert db.bulk_calls == []


@pytest.mark.notifications
def test_missing_user_still_fails_closed_in_batch():
    db = _UserDB([10])  # 11 does not exist
    h = _Harness(db)
    result = h.validate_mentions(1, _user_mentions(10, 11))

    assert [m.valid for m in result] == [True, False]
    assert result[1].error == "User not found"
    assert db.bulk_calls == [(10, 11)]
    assert h.per_user_calls == []


@pytest.mark.notifications
def test_large_audience_is_chunked_under_bind_cap():
    from src.core.notifications.manager.helpers import _USERS_EXIST_CHUNK_SIZE

    ids = list(range(3000, 3000 + 1200))
    db = _UserDB(ids)
    h = _Harness(db)
    result = h.validate_mentions(1, _user_mentions(*ids))

    # Non-vacuity guard: without an exact count, all(...) passes on an empty result.
    assert len(result) == 1200
    assert all(m.valid for m in result)
    assert len(db.bulk_calls) == 3  # 500 + 500 + 200
    for call in db.bulk_calls:
        assert len(call) <= _USERS_EXIST_CHUNK_SIZE


@pytest.mark.notifications
def test_bulk_failure_falls_back_to_exact_per_user_path():
    ids = [41, 42, 43]
    db = _UserDB(ids, fail=True)
    h = _Harness(db)
    result = h.validate_mentions(1, _user_mentions(*ids))

    assert all(m.valid for m in result)
    assert db.bulk_calls == [tuple(ids)]
    assert h.per_user_calls == ids  # no user lost on the failure path


@pytest.mark.notifications
def test_auth_bulk_resolver_is_preferred_when_available():
    ids = [61, 62]
    auth = _Auth([61])
    db = _UserDB([])
    h = _Harness(db, auth=auth)
    result = h.validate_mentions(1, _user_mentions(*ids))

    assert [m.valid for m in result] == [True, False]
    assert auth.calls == [tuple(ids)]
    assert db.bulk_calls == []
    assert h.per_user_calls == []
