"""PERF-134: picking the server sticker pack must be a bounded SQL read.

The sticker-upload hot path used to call ``get_server_packs`` (which fetched
every pack for the server) and then select one with ``next(...)`` in Python.
``StickerManager.get_server_pack`` performs that selection in SQL with a
WHERE/ORDER/LIMIT clause, keeping the membership gate and the fail-closed
"no pack" result intact. Assertions are call counts and values only.
"""

from types import SimpleNamespace

import pytest

from src.core.stickers.exceptions import PermissionDeniedError
from src.core.stickers.manager import StickerManager
from src.core.stickers.models import PackType

pytestmark = pytest.mark.unit

SERVER_ID = 1
USER_ID = 7


def _row(pack_id, created_at):
    return {
        "id": pack_id,
        "name": "pack-%s" % pack_id,
        "description_encrypted": None,
        "pack_type": PackType.SERVER.value,
        "server_id": SERVER_ID,
        "created_by": USER_ID,
        "created_at": created_at,
        "updated_at": created_at,
        "is_public": 0,
        "sticker_count": 0,
    }


class _DB:
    def __init__(self, rows):
        self._rows = list(rows)
        self.one_calls = []
        self.all_calls = []

    def fetch_one(self, sql, params=()):
        self.one_calls.append((" ".join(sql.split()), tuple(params)))
        return self._rows[0] if self._rows else None

    def fetch_all(self, sql, params=()):
        self.all_calls.append((" ".join(sql.split()), tuple(params)))
        return list(self._rows)


class _Servers:
    def __init__(self, member=True):
        self.member = member
        self.calls = []

    def get_member(self, server_id, user_id):
        self.calls.append((server_id, user_id))
        return SimpleNamespace(user_id=user_id) if self.member else None


def _manager(rows, member=True):
    db = _DB(rows)
    manager = StickerManager(db)
    servers = _Servers(member)
    manager._servers = servers
    return manager, db, servers


def test_server_pack_is_one_bounded_query_and_returns_first_ordered_value():
    # Two rows would have been materialised by the old list-and-scan path.
    manager, db, servers = _manager([_row(11, 200), _row(12, 100)])

    pack = manager.get_server_pack(USER_ID, SERVER_ID)

    assert pack is not None
    assert pack.name == "pack-11"
    assert len(db.one_calls) == 1
    assert db.all_calls == []
    sql, params = db.one_calls[0]
    assert "p.server_id = ?" in sql
    assert "p.pack_type = ?" in sql
    assert "ORDER BY p.created_at DESC LIMIT 1" in sql
    assert params == (SERVER_ID, PackType.SERVER.value)
    assert servers.calls == [(SERVER_ID, USER_ID)]


def test_server_pack_non_member_is_denied_before_any_read():
    manager, db, servers = _manager([_row(11, 200)], member=False)

    with pytest.raises(PermissionDeniedError):
        manager.get_server_pack(USER_ID, SERVER_ID)

    assert db.one_calls == []
    assert db.all_calls == []
    assert servers.calls == [(SERVER_ID, USER_ID)]


def test_server_pack_absent_returns_none_fail_closed():
    manager, db, servers = _manager([])

    assert manager.get_server_pack(USER_ID, SERVER_ID) is None
    assert len(db.one_calls) == 1
    assert db.all_calls == []
