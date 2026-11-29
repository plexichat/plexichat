"""SECURITY: group deletion must require a genuine-int conversation owner id.

``ConversationService.delete_conversation`` gates the privileged group delete
on ``conv.owner_id != user_id`` against the authoritative conversation row,
whose ``owner_id`` is copied verbatim from the DB by ``row_to_model``. A
malformed-but-coercible owner value (float ``7.0`` or bool ``True``) compares
equal to a *different* caller's genuine integer id, so a mere member is
mistaken for the group owner and can delete somebody else's group. Require a
genuine int owner id and fail closed otherwise; ``type()`` (not
``isinstance``) rejects bool, an int subclass.

Run with: pytest -n 0 src/tests/security/test_group_delete_owner_strict_int.py
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.models import ConversationType
from src.core.messaging.services import conversation as conv_mod
from src.core.messaging.services.conversation import ConversationService

CONV_ID = 10


def _service(owner_id, deleted):
    """ConversationService whose conversation row carries a controlled owner."""
    svc = object.__new__(ConversationService)
    conv = SimpleNamespace(
        conversation_type=ConversationType.GROUP,
        owner_id=owner_id,
    )
    svc.get_conversation = lambda cid, uid: conv  # caller is a participant
    svc._get_timestamp = lambda: 0

    def _soft_delete_if_owner(cid, now, uid):
        deleted.append((cid, now))
        return 1

    svc._repo = SimpleNamespace(
        soft_delete=lambda cid, now: deleted.append((cid, now)),
        # The group path binds the delete to the authoritative owner predicate.
        soft_delete_if_owner=_soft_delete_if_owner,
    )
    return svc


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(conv_mod, "invalidate_pattern", lambda *a, **k: None)


@pytest.mark.parametrize("coercible_owner, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_owner_cannot_delete_group(coercible_owner, actor_id):
    """A coerced row owner id must not let a member delete the group."""
    deleted = []
    with pytest.raises(ConversationAccessDeniedError):
        _service(coercible_owner, deleted).delete_conversation(actor_id, CONV_ID)
    assert deleted == []


def test_genuine_owner_can_still_delete_group():
    """Control: a genuine int owner can still delete their group."""
    deleted = []
    assert _service(7, deleted).delete_conversation(7, CONV_ID) is True
    assert len(deleted) == 1


def test_genuine_non_owner_still_denied():
    """Control: a genuine int owner id for another user still denies."""
    deleted = []
    with pytest.raises(ConversationAccessDeniedError):
        _service(8, deleted).delete_conversation(7, CONV_ID)
    assert deleted == []
