"""Pack-creator id from the authoritative row must be a genuine int.

``StickerPack.created_by`` is projected from ``sticker_packs.created_by``.
Both the pack-mutation owner gate (``StickerManager._user_owns_pack``) and the
send-time permission query (``StickerUsageDiscoveryMixin.can_use_sticker``)
compared that DB-sourced value to the actor id with a loose ``==``. A
malformed-but-coercible value (``7.0`` or ``True``) compares equal to a
stranger's id, so a stranger can delete/update another user's personal pack
and send that pack's stickers.
"""

from types import SimpleNamespace

import pytest

from src.core.stickers.exceptions import PermissionDeniedError
from src.core.stickers.manager import StickerManager
from src.core.stickers.models import PackType, StickerPack

pytestmark = pytest.mark.unit

PACK_ID = 500
STICKER_ID = 900


class _DB:
    def __init__(self, creator_id):
        self.creator_id = creator_id
        self.writes = []

    def fetch_one(self, sql, params=()):
        if "sticker_packs" in sql:
            return {
                "id": PACK_ID,
                "name": "Victim pack",
                "description_encrypted": None,
                "pack_type": PackType.PERSONAL.value,
                "server_id": None,
                "created_by": self.creator_id,
                "created_at": 0,
                "updated_at": 0,
                "is_public": 0,
                "sticker_count": 0,
            }
        return None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        self.writes.append((" ".join(sql.split()), tuple(params)))
        return SimpleNamespace(rowcount=1)

    def begin_transaction(self):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass


def _manager(creator_id):
    db = _DB(creator_id)
    mgr = StickerManager(db)
    cache = SimpleNamespace(
        invalidate_pack=lambda pid: None,
        invalidate_sticker=lambda sid: None,
    )
    mgr._sticker_pack_id_cache = lambda: cache
    mgr._purge_sticker_media = lambda uid, url: None
    return mgr, db


def _pack(creator_id):
    return StickerPack(
        id=PACK_ID,
        name="Victim pack",
        pack_type=PackType.PERSONAL,
        server_id=None,
        created_by=creator_id,
    )


# (malformed row value, stranger's genuine integer id): the row coerces equal
# to the stranger while the real creator is a different user.
_MALFORMED = [
    (7.0, 7),   # REAL-affinity column: 7.0 == 7
    (True, 1),  # bool is an int subclass: True == 1
]


@pytest.mark.parametrize("creator_id,stranger", _MALFORMED)
def test_delete_pack_rejects_coercible_creator_row(creator_id, stranger):
    mgr, db = _manager(creator_id)
    mgr.get_pack = lambda pid, uid: _pack(creator_id)
    with pytest.raises(PermissionDeniedError):
        mgr.delete_pack(stranger, PACK_ID)
    assert db.writes == [], "a stranger committed the pack deletion"


@pytest.mark.parametrize("creator_id,stranger", _MALFORMED)
def test_can_use_sticker_rejects_coercible_creator_row(creator_id, stranger):
    mgr, db = _manager(creator_id)
    mgr._sticker_pack_id = lambda sid: PACK_ID
    mgr._pack_authz = lambda pid: (PackType.PERSONAL, None, creator_id)
    assert mgr.can_use_sticker(stranger, STICKER_ID) is False


def test_genuine_int_creator_row_keeps_authority():
    mgr, db = _manager(7)
    mgr.get_pack = lambda pid, uid: _pack(7)
    assert mgr.delete_pack(7, PACK_ID) is True
    assert any(sql.startswith("DELETE FROM sticker_packs") for sql, _ in db.writes)


def test_genuine_int_creator_row_can_use_sticker():
    mgr, db = _manager(7)
    mgr._sticker_pack_id = lambda sid: PACK_ID
    mgr._pack_authz = lambda pid: (PackType.PERSONAL, None, 7)
    assert mgr.can_use_sticker(7, STICKER_ID) is True
