"""Regression: DatabaseStorage prefix lookups must treat the prefix literally.

``get_keys_by_prefix``/``delete_by_prefix`` built ``key LIKE '<prefix>%'``
with the raw prefix, so LIKE metacharacters in the prefix acted as
wildcards: ``_`` matched any single character and ``%`` matched everything.
A prefix such as ``"_"`` (or any benign prefix containing ``_``/``%``, e.g. a
route or user-derived namespace) therefore matched -- and for the delete
path, wiped -- buckets belonging to other prefixes, resetting their rate
limits. The memory backend already treats the prefix as a literal
``startswith``; these tests pin the database backend to the same contract.

The storage is backed by a thin real-SQLite adapter (same execute/fetch
surface the ``Database`` class exposes) so the LIKE semantics under test
are the engine's own, without needing the migrated application schema.
"""

import sqlite3

import pytest

from src.core.ratelimit.storage.database import DatabaseStorage

pytestmark = pytest.mark.unit


class _SqliteDbAdapter:
    type = "sqlite"

    def __init__(self):
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row

    def execute(self, sql, params=()):
        cursor = self._conn.execute(sql, tuple(params))
        self._conn.commit()
        return cursor

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self._conn.execute(sql, tuple(params))]

    def fetch_one(self, sql, params=()):
        row = self._conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def upsert(self, table, columns, values, conflict_columns):
        cols = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        updates = ", ".join(
            f"{col} = excluded.{col}" for col in columns if col not in conflict_columns
        )
        conflict = ", ".join(conflict_columns)
        self._conn.execute(
            f"INSERT INTO {table} ({cols}) VALUES ({placeholders}) "
            f"ON CONFLICT ({conflict}) DO UPDATE SET {updates}",
            tuple(values),
        )
        self._conn.commit()


@pytest.fixture
def storage():
    return DatabaseStorage(_SqliteDbAdapter())


def _seed(storage: DatabaseStorage, keys) -> None:
    for key in keys:
        storage.set_bucket(key, {"tokens": 1})


def test_underscore_in_prefix_is_literal(storage):
    _seed(storage, ["user_1:route", "userX1:route", "usera1:route"])
    assert storage.get_keys_by_prefix("user_1") == ["user_1:route"]


def test_percent_in_prefix_is_literal(storage):
    _seed(storage, ["pct%:1", "pctax:1", "%all:1", "plain:1"])
    assert storage.get_keys_by_prefix("pct%") == ["pct%:1"]


def test_bare_wildcards_do_not_match_everything(storage):
    _seed(storage, ["_alpha:1", "beta:1", "%gamma:1"])
    assert sorted(storage.get_keys_by_prefix("%")) == ["%gamma:1"]
    assert sorted(storage.get_keys_by_prefix("_")) == ["_alpha:1"]


def test_backslash_in_prefix_is_literal(storage):
    _seed(storage, [r"a\b:1", "axb:1"])
    assert storage.get_keys_by_prefix("a\\") == [r"a\b:1"]


def test_delete_by_wildcard_prefix_only_deletes_literal_matches(storage):
    _seed(storage, ["_under:1", "xunder:1", "plain:1"])
    assert storage.delete_by_prefix("_") == 1
    assert storage.get_bucket("_under:1") is None
    assert storage.get_bucket("xunder:1") is not None
    assert storage.get_bucket("plain:1") is not None


def test_delete_by_percent_prefix_cannot_wipe_all_buckets(storage):
    _seed(storage, ["one:1", "two:2"])
    assert storage.delete_by_prefix("%") == 0
    assert storage.get_bucket("one:1") is not None
    assert storage.get_bucket("two:2") is not None


def test_empty_prefix_still_matches_all(storage):
    _seed(storage, ["one:1", "two:2"])
    assert sorted(storage.get_keys_by_prefix("")) == ["one:1", "two:2"]
    assert storage.delete_by_prefix("") == 2
