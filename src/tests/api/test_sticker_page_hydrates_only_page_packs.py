"""Perf regression: a sticker page must hydrate only its own packs.

BEFORE: ``_load_server_stickers_page`` batch-fetched stickers for EVERY
pack on the server and built a ``StickerPackResponse`` for each, then
sliced ``response_packs[offset : offset + limit]``. A ``limit=1`` request
therefore paid for the whole server library.

AFTER: the pack list is paged first (after the cross-server IDOR filter),
so the batched query and the response models only cover the returned
packs. The page content is unchanged.
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.stickers import _load_server_stickers_page
from src.core.database import invalidate_pattern

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]

_USER_ID = 4242
_SERVER_ID = 9871


@pytest.fixture(autouse=True)
def _clear_sticker_caches():
    invalidate_pattern("server_stickers_api:*")
    yield
    invalidate_pattern("server_stickers_api:*")


class _RecordingDB:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def fetch_all(self, sql, params=None):
        self.calls.append(tuple(params or ()))
        wanted = set(params or ())
        return [row for row in self.rows if row["pack_id"] in wanted]


class _FakeManager:
    def __init__(self, db):
        self._db = db

    def _row_to_sticker(self, row):
        return SimpleNamespace(**row)


def _pack(pack_id):
    return SimpleNamespace(
        id=pack_id,
        name=f"pack-{pack_id}",
        pack_type="server",
        server_id=_SERVER_ID,
        sticker_count=1,
    )


def _sticker_row(pack_id):
    return {
        "pack_id": pack_id,
        "id": 9000 + pack_id,
        "name": f"sticker-{pack_id}",
        "format": "png",
        "url": f"https://cdn.test/{pack_id}.png",
        "size": 10,
        "tags": [],
    }


@pytest.fixture
def sticker_module(monkeypatch):
    db = _RecordingDB([_sticker_row(pid) for pid in range(1, 6)])
    manager = _FakeManager(db)
    packs = [_pack(pid) for pid in range(1, 6)]
    module = SimpleNamespace(
        _get_manager=lambda: manager,
        get_server_packs=lambda user_id, server_id: list(packs),
    )
    monkeypatch.setattr(api, "get_stickers", lambda: module)
    return db


async def test_sticker_page_fetches_only_page_packs(sticker_module):
    page = await _load_server_stickers_page(_SERVER_ID, _USER_ID, 2, 1)

    assert [p.id for p in page] == ["2", "3"]
    assert [[s.name for s in p.stickers] for p in page] == [
        ["sticker-2"],
        ["sticker-3"],
    ]
    # Exactly one batched query, scoped to the packs on this page -- not
    # to the server's whole pack library (1..5).
    assert sticker_module.calls == [(2, 3)]


async def test_sticker_tail_page_fetches_only_its_pack(sticker_module):
    page = await _load_server_stickers_page(_SERVER_ID, _USER_ID, 2, 4)

    assert [p.id for p in page] == ["5"]
    assert sticker_module.calls == [(5,)]
