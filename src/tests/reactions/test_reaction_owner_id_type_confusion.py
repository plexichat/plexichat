"""SECURITY: DM/group reaction wipes must require a genuine-int conversation owner id.

``remove_all_reactions`` and ``remove_all_reactions_for_emoji`` used a loose
``conv["owner_id"] != user_id`` comparison against the authoritative conversation
row. A malformed-but-coercible owner id (a float such as ``7.0``, or ``True``)
compares equal to a non-owner's integer id, so a member-role participant is
mistaken for the group owner and can wipe every reaction on a message without
the owner/admin role the gate was meant to enforce.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.reactions.exceptions import PermissionDeniedError
from src.core.reactions.manager import ReactionManager

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.reactions]

CONV_ID = 10
MESSAGE_ID = 20


class _FakeDB:
    """DB double whose conversation row carries a coercible owner id."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.deleted = False

    def fetch_one(self, sql, params=()):
        if "FROM msg_messages" in sql and "SELECT *" in sql:
            return {
                "id": MESSAGE_ID,
                "conversation_id": CONV_ID,
                "author_id": 99,
                "deleted": 0,
            }
        if "SELECT 1 FROM msg_participants" in sql:
            return {"1": 1}  # caller is a participant
        if "FROM srv_channels" in sql:
            return None  # no backing server channel -> group/DM path
        if "FROM msg_conversations" in sql and "SELECT *" in sql:
            return {"id": CONV_ID, "owner_id": self.owner_id}
        if "SELECT role FROM msg_participants" in sql:
            return {"role": "member"}  # caller is NOT owner/admin
        if "COUNT(*) as count" in sql:
            return {"count": 1}
        return None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        if "DELETE FROM react_reactions" in sql:
            self.deleted = True
        return SimpleNamespace(rowcount=1)


def _manager(db):
    with patch.object(ReactionManager, "_migrate_emoji_table"):
        mgr = ReactionManager(db)
    mgr._servers = None
    mgr._relationships = None
    return mgr


@pytest.mark.parametrize("coercible_owner,caller_id", [(7.0, 7), (True, 1)])
def test_wipe_all_reactions_denies_coercible_owner_id(coercible_owner, caller_id):
    db = _FakeDB(coercible_owner)
    mgr = _manager(db)
    with pytest.raises(PermissionDeniedError):
        mgr.remove_all_reactions(caller_id, MESSAGE_ID)
    assert db.deleted is False


@pytest.mark.parametrize("coercible_owner,caller_id", [(7.0, 7), (True, 1)])
def test_wipe_emoji_reactions_denies_coercible_owner_id(coercible_owner, caller_id):
    db = _FakeDB(coercible_owner)
    mgr = _manager(db)
    with pytest.raises(PermissionDeniedError):
        mgr.remove_all_reactions_for_emoji(caller_id, MESSAGE_ID, ":x:")
    assert db.deleted is False


def test_genuine_int_owner_can_still_wipe():
    """Control: a genuine integer owner id keeps the legitimate shortcut."""
    db = _FakeDB(7)
    mgr = _manager(db)
    assert mgr.remove_all_reactions(7, MESSAGE_ID) == 1
    assert db.deleted is True
