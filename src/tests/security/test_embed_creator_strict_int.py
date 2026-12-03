"""SECURITY: embed owner authorization must require a genuine-int creator id.

``EmbedCRUDMixin.update_embed`` / ``delete_embed`` compared ``created_by``
(copied verbatim by ``_row_to_embed`` from the authoritative ``embed_embeds``
row) with ``!=`` against the caller's id. A malformed-but-coercible value (a
float id such as ``7.0``, or ``True``) compares equal to a *different* caller's
genuine integer id, so a stranger could rewrite or delete somebody else's
embed. Require a genuine int creator id and fail closed otherwise; ``type()``
(not ``isinstance``) rejects bool, an int subclass.

Run with: pytest -n 0 src/tests/security/test_embed_creator_strict_int.py
"""

from types import SimpleNamespace

import pytest

from src.core.embeds.exceptions import PermissionDeniedError
from src.core.embeds.manager.crud import EmbedCRUDMixin


class _FakeDB:
    def __init__(self):
        self.executed = []

    def execute(self, query, params=()):
        self.executed.append((query, params))


def _manager(creator_id):
    mgr = object.__new__(EmbedCRUDMixin)
    mgr._db = _FakeDB()
    mgr.get_embed = lambda embed_id: SimpleNamespace(
        id=embed_id,
        created_by=creator_id,
        title="private",
        description=None,
        url=None,
        timestamp=None,
        color=None,
        footer=None,
        image=None,
        thumbnail=None,
        author=None,
        provider=None,
        fields=[],
        created_at=0,
        is_url_preview=False,
        source_url=None,
    )
    return mgr


@pytest.mark.parametrize("coerced_creator, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_creator_cannot_delete_embed(coerced_creator, actor_id):
    mgr = _manager(coerced_creator)
    with pytest.raises(PermissionDeniedError):
        mgr.delete_embed(actor_id, 10)
    # Nothing may be written on the rejected path.
    assert mgr._db.executed == []


def test_genuine_creator_can_delete_embed():
    mgr = _manager(7)
    assert mgr.delete_embed(7, 10) is True
    assert len(mgr._db.executed) == 3


def test_genuine_non_creator_still_denied():
    mgr = _manager(8)
    with pytest.raises(PermissionDeniedError):
        mgr.delete_embed(7, 10)
