"""Bounded decode of the multi-node shared relational bucket read path.

``DatabaseStorage`` is a shipped distributed backend: every worker reads and
rewrites the same ``ratelimit_buckets.data`` JSON document. The old read fed
that peer-writable text straight to ``json.loads`` and installed the result as
the enforcement bucket. These tests pin the byte ceiling before parse and the
depth / node / key / string / sequence / finite-float limits on the decoded
tree, with an empty bucket as the fail-closed default. The fake is fully
in-process -- no real database, no Valkey, no sleeps.
"""

import json

import pytest

from src.core.ratelimit.storage.database import (
    MAX_DB_BUCKET_STATE_BYTES,
    MAX_DB_BUCKET_STATE_DEPTH,
    MAX_DB_BUCKET_STATE_NODES,
    decode_database_bucket_state,
)

pytestmark = pytest.mark.unit


def test_oversized_raw_is_refused_before_parse():
    raw = json.dumps({"bucket_type": "route"})
    raw += " " * (MAX_DB_BUCKET_STATE_BYTES + 1)
    assert decode_database_bucket_state(raw) is None
    assert decode_database_bucket_state(raw.encode("utf-8")) is None


def test_deep_tree_is_refused_within_iterative_walk():
    def tree(depth):
        if depth == 0:
            return True
        return {f"k{i}": tree(depth - 1) for i in range(4)}

    raw = tree(6)  # 4**6 leaves, depth 7
    assert MAX_DB_BUCKET_STATE_DEPTH == 12
    assert MAX_DB_BUCKET_STATE_NODES == 1024
    assert decode_database_bucket_state(raw) is None


def test_shape_and_finite_float_limits_are_refused():
    assert decode_database_bucket_state({"k" * 257: 1}) is None
    assert decode_database_bucket_state({"s": "a" * (16 * 1024 + 1)}) is None
    assert decode_database_bucket_state({"s": ["a"] * 513}) is None
    assert decode_database_bucket_state({"s": float("nan")}) is None
    assert decode_database_bucket_state({"s": float("inf")}) is None
    assert decode_database_bucket_state(7) is None
    assert decode_database_bucket_state("not json") is None
    assert decode_database_bucket_state(None) is None


def test_valid_bucket_is_returned_as_a_copy():
    raw = '{"bucket_type": "route", "request_count": 3, "tokens": 1.5}'
    out = decode_database_bucket_state(raw)
    assert out == {"bucket_type": "route", "request_count": 3, "tokens": 1.5}
    out["request_count"] = 99
    assert json.loads(raw)["request_count"] == 3


class _FakeSharedDb:
    """In-process stand-in for the peer-writable bucket table."""

    type = "sqlite"

    class _Cursor:
        rowcount = 1

    def __init__(self, raw):
        self.raw = raw
        self.executed = []

    def execute(self, sql, *_args, **_kwargs):
        self.executed.append(sql)
        return self._Cursor()

    def fetch_one(self, *_args, **_kwargs):
        return {"tokens": 2.0, "last_update": 1.0, "data": self.raw}

    def insert_or_ignore(self, *_args, **_kwargs):
        return None

    def upsert(self, *_args, **_kwargs):
        return None

    def fetch_all(self, *_args, **_kwargs):
        return [{"c": 1}]


def _storage(raw):
    from src.core.ratelimit.storage.database import DatabaseStorage

    storage = DatabaseStorage.__new__(DatabaseStorage)
    storage._db = _FakeSharedDb(raw)
    storage._write_count = 0
    return storage


def test_get_bucket_fails_closed_on_poisoned_peer_row():
    poisoned = json.dumps({"x": ["a"] * 513})
    state = _storage(poisoned).get_bucket("k")
    assert state == {"tokens": 2.0, "last_update": 1.0}


def test_get_bucket_reads_bounded_peer_row():
    raw = json.dumps({"bucket_type": "route", "request_count": 4})
    state = _storage(raw).get_bucket("k")
    assert state == {
        "tokens": 2.0,
        "last_update": 1.0,
        "bucket_type": "route",
        "request_count": 4,
    }


def test_update_bucket_starts_from_empty_state_on_poisoned_row():
    storage = _storage("[" + "a" * (MAX_DB_BUCKET_STATE_BYTES + 1) + "]")
    seen = {}

    def mutate(state):
        seen.update(state)

    storage.update_bucket("k", mutate)
    assert "request_count" not in seen
    assert seen["tokens"] == 2.0
