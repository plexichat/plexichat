"""GET /features/channels/{id}/slowmode must reuse its loaded channel row.

The route loads the authoritative ``srv_channels`` row (id, server_id,
slowmode_seconds) and then used to call ``get_channel(cid, user_id)`` purely
as a membership + channels.view gate. That helper issues a second point read
of the identical row. The row-accepting ``channel_row_visible`` gate makes the
same live decision from the row already in hand.
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.features import slowmode as route_mod

CHANNEL_ID = 123456789
SERVER_ID = 987654321
USER_ID = 555555555


def _actor():
    return SimpleNamespace(user_id=USER_ID, token_type="user")


class _FakeDB:
    def __init__(self, row):
        self.row = row
        self.channel_selects = 0

    def fetch_one(self, sql, params):
        if "FROM srv_channels" in sql:
            self.channel_selects += 1
            return dict(self.row)
        raise AssertionError("unexpected fetch_one: " + sql)


class _FakeServers:
    def __init__(self, db, visible=True, expose_row_gate=True):
        self._db = db
        self._visible = visible
        self.get_channel_calls = []
        self.row_gate_calls = []
        if expose_row_gate:

            def channel_row_visible(channel_row, user_id):
                self.row_gate_calls.append((dict(channel_row), int(user_id)))
                return self._visible

            self.channel_row_visible = channel_row_visible

    def get_channel(self, cid, uid):
        self.get_channel_calls.append((int(cid), int(uid)))
        # Real ServerManager.get_channel re-reads the same srv_channels row.
        self._db.channel_selects += 1
        if not self._visible:
            return None
        return SimpleNamespace(id=int(cid), server_id=SERVER_ID)

    def channel_exists(self, cid):
        return True


def _call(monkeypatch, db, servers):
    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return asyncio.run(route_mod.get_channel_slowmode(str(CHANNEL_ID), _actor()))


def _row():
    return {
        "id": CHANNEL_ID,
        "server_id": SERVER_ID,
        "slowmode_seconds": 30,
    }


def test_get_slowmode_reuses_loaded_channel_row(monkeypatch):
    db = _FakeDB(_row())
    servers = _FakeServers(db, visible=True)

    result = _call(monkeypatch, db, servers)

    assert result == {
        "channel_id": str(CHANNEL_ID),
        "slowmode_seconds": 30,
    }
    assert db.channel_selects == 1, (
        f"expected exactly one srv_channels read, saw {db.channel_selects}"
    )
    assert servers.get_channel_calls == [], "get_channel must not re-read the row"
    assert servers.row_gate_calls == [(_row(), USER_ID)], (
        "the already-loaded row must be handed to channel_row_visible"
    )


def test_get_slowmode_denied_uses_row_gate_without_refetch(monkeypatch):
    db = _FakeDB(_row())
    servers = _FakeServers(db, visible=False)

    with pytest.raises(HTTPException) as exc:
        _call(monkeypatch, db, servers)
    assert exc.value.status_code == 403
    assert db.channel_selects == 1, (
        f"denied path still re-read the row ({db.channel_selects} reads)"
    )
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [(_row(), USER_ID)]


def test_get_slowmode_falls_back_for_legacy_stub(monkeypatch):
    db = _FakeDB(_row())
    servers = _FakeServers(db, visible=True, expose_row_gate=False)

    result = _call(monkeypatch, db, servers)

    assert result["slowmode_seconds"] == 30
    assert servers.get_channel_calls == [(CHANNEL_ID, USER_ID)]
    assert servers.row_gate_calls == []
