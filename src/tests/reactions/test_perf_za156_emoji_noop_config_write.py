"""PERF-ZA156: an identical emoji config save must not evict the warm catalog.

The admin emoji-settings PATCH resubmits the editable form, so a save that
leaves the name untouched used to rewrite react_custom_emoji and evict the core
catalog cache; the next detail/list read then rehydrated from the database.
These tests pin the bounded-work contract with scalar counters only.
"""

from __future__ import annotations

import pytest

from src.core.reactions.manager import ReactionManager

pytestmark = pytest.mark.performance


class _Cursor:
    rowcount = 1


class _CountingDB:
    def __init__(self):
        self.rows = {}
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append(("fetch_all", tuple(params), sql))
        rows = [dict(r) for r in self.rows.values() if r["server_id"] == params[0]]
        return sorted(rows, key=lambda r: r["name"])

    def fetch_one(self, sql, params=()):
        self.calls.append(("fetch_one", tuple(params), sql))
        if "SELECT * FROM react_custom_emoji WHERE id = ?" in sql:
            row = self.rows.get(params[0])
            return dict(row) if row else None
        if "SELECT 1 FROM react_custom_emoji WHERE server_id" in sql:
            for row in self.rows.values():
                if (
                    row["server_id"] == params[0]
                    and row["name"] == params[1]
                    and row["id"] != params[2]
                ):
                    return {"1": 1}
            return None
        return None

    def execute(self, sql, params=()):
        self.calls.append(("execute", tuple(params), sql))
        if "UPDATE react_custom_emoji SET name = ?" in sql:
            name, eid = params
            self.rows[eid]["name"] = name
        return _Cursor()

    def begin_transaction(self):
        return None

    def commit(self):
        return None

    def rollback(self):
        return None


def _manager(monkeypatch, db):
    monkeypatch.setattr(ReactionManager, "_migrate_emoji_table", lambda self: None)
    mgr = ReactionManager(db=db, servers_module=None, media_module=None)
    mgr._require_manage_server = lambda *a, **k: None
    return mgr


def _seed(emoji_id=1, server_id=10, name="wave"):
    return {
        "id": emoji_id,
        "server_id": server_id,
        "name": name,
        "animated": 0,
        "url": "/e/1.png",
        "size": 100,
        "width": 32,
        "height": 32,
        "created_by": 7,
        "available": 1,
        "created_at": 1,
        "uploader_username": "tester",
    }


def test_identical_config_save_does_not_rewrite_or_evict(monkeypatch):
    db = _CountingDB()
    db.rows[1] = _seed()
    mgr = _manager(monkeypatch, db)

    # Warm both cached read shapes from committed rows.
    assert mgr.get_server_custom_emojis(10)[0].name == "wave"
    assert mgr.get_custom_emoji(1).name == "wave"
    warm = len(db.calls)
    writes = sum(1 for c in db.calls if c[0] == "execute")
    assert warm == 2

    # The form resubmits the same name in a different case; the validator
    # normalises it to the stored value, so nothing actually changed.
    result = mgr.update_custom_emoji(7, 1, name="WAVE")
    assert result.name == "wave"

    # No identical row rewrite and no duplicate-name pre-check either.
    assert sum(1 for c in db.calls if c[0] == "execute") == writes
    assert len(db.calls) == warm

    # Both cached read shapes survive the no-op save: no rehydration.
    assert mgr.get_server_custom_emojis(10)[0].name == "wave"
    assert mgr.get_custom_emoji(1).name == "wave"
    assert len(db.calls) == warm


def test_genuine_rename_still_writes_and_evicts(monkeypatch):
    db = _CountingDB()
    db.rows[1] = _seed()
    mgr = _manager(monkeypatch, db)

    assert mgr.get_server_custom_emojis(10)[0].name == "wave"
    assert mgr.get_custom_emoji(1).name == "wave"

    result = mgr.update_custom_emoji(7, 1, name="renamed")
    assert result.name == "renamed"
    assert (
        sum(
            1
            for c in db.calls
            if c[0] == "execute" and "UPDATE react_custom_emoji" in c[2]
        )
        == 1
    )

    # A genuine rename still refreshes the cached payloads from the row.
    assert mgr.get_server_custom_emojis(10)[0].name == "renamed"
    assert mgr.get_custom_emoji(1).name == "renamed"
