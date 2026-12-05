"""Regression: automod backfill counts servers with len(), not a per-row loop.

Assertions are scalar/call-count only: the sized rows record how many times
len() and iteration are used, and the backfill must return the len() value
after exactly one pass over the rows. No timing is involved.
"""

import pytest

from src.server import initializer

pytestmark = pytest.mark.unit


class _SizedRows:
    def __init__(self, rows):
        self._rows = list(rows)
        self.len_calls = 0
        self.iter_calls = 0

    def __len__(self):
        self.len_calls += 1
        return len(self._rows)

    def __iter__(self):
        self.iter_calls += 1
        if self.iter_calls > 1:
            raise AssertionError("server rows were iterated more than once")
        return iter(self._rows)


def _backfill(monkeypatch, rows):
    monkeypatch.setattr(
        initializer.config,
        "get",
        lambda key, default=None: {"enabled": True} if key == "automod" else default,
    )

    class FakeDB:
        def fetch_all(self, query, params=()):
            return rows

    seen = []

    class FakeAutomod:
        def ensure_default_rules(self, server_id, user_id):
            seen.append((server_id, user_id))

    return initializer.backfill_automod_default_rules(FakeDB(), FakeAutomod()), seen


def test_backfill_count_is_len_of_sized_rows_and_single_pass(monkeypatch):
    rows = _SizedRows(
        [
            {"id": 11, "owner_id": 7},
            {"id": 12, "owner_id": 8},
            {"id": 13, "owner_id": 9},
        ]
    )
    count, seen = _backfill(monkeypatch, rows)
    assert count == 3
    assert rows.len_calls == 1
    assert rows.iter_calls == 1
    assert seen == [(11, 7), (12, 8), (13, 9)]


def test_backfill_count_is_zero_for_empty_sized_rows(monkeypatch):
    rows = _SizedRows([])
    count, seen = _backfill(monkeypatch, rows)
    assert count == 0
    assert rows.len_calls == 1
    assert rows.iter_calls == 1
    assert seen == []
