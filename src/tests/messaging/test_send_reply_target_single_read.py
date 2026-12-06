"""The send path must validate a reply target with ONE scoped read.

``send_message`` used to probe the reply target twice: ``exists_in_conversation``
(a conversation-scoped ``SELECT`` that already filters ``deleted = 0``) and
then ``get_by_id`` (a second ``SELECT *`` of the same row) purely to re-check
the deleted flag the first probe had just excluded. Every reply paid the extra
round trip. These are scalar call-count/verdict assertions, no timing.
"""

import pytest

from src.core.messaging.exceptions import MessageNotFoundError

pytestmark = pytest.mark.messaging


def _spy_reply_reads(messaging_manager, target_id, monkeypatch):
    """Record the repo reads addressed to ``target_id`` during one send."""
    repo = messaging_manager._message_svc._repo
    reads = []
    real_exists = repo.exists_in_conversation
    real_get = repo.get_by_id

    def exists_spy(message_id, conversation_id):
        if int(message_id) == int(target_id):
            reads.append("exists_in_conversation")
        return real_exists(message_id, conversation_id)

    def get_spy(message_id, *args, **kwargs):
        if int(message_id) == int(target_id):
            reads.append("get_by_id")
        return real_get(message_id, *args, **kwargs)

    monkeypatch.setattr(repo, "exists_in_conversation", exists_spy)
    monkeypatch.setattr(repo, "get_by_id", get_spy)
    return reads


class TestReplyTargetSingleRead:
    def test_reply_target_is_read_once(
        self, db, messaging_manager, two_users, monkeypatch
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        original = messaging_manager.send_message(sender.id, dm.id, "original")

        reads = _spy_reply_reads(messaging_manager, original.id, monkeypatch)
        reply = messaging_manager.send_message(
            sender.id, dm.id, "reply", reply_to_id=original.id
        )

        assert reply.reply_to_id == original.id
        assert reads == ["exists_in_conversation"], reads

    def test_reply_to_deleted_target_still_rejected(
        self, db, messaging_manager, two_users
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        original = messaging_manager.send_message(sender.id, dm.id, "original")
        messaging_manager.delete_message(sender.id, original.id)

        with pytest.raises(MessageNotFoundError):
            messaging_manager.send_message(
                sender.id, dm.id, "reply", reply_to_id=original.id
            )

    def test_reply_to_target_in_another_conversation_still_rejected(
        self, db, messaging_manager, two_users
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        original = messaging_manager.send_message(sender.id, dm.id, "original")
        group = messaging_manager.create_group(
            owner_id=sender.id, name="other", participant_ids=[recipient.id]
        )

        with pytest.raises(MessageNotFoundError):
            messaging_manager.send_message(
                sender.id, group.id, "reply", reply_to_id=original.id
            )
