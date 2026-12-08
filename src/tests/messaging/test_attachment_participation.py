"""Regression tests: attachment mutations re-check conversation participation.

``AttachmentService.add_attachment`` and ``delete_attachment`` authorized the
message author on authorship alone. A user who authored a message but was
later removed from the conversation (kick/ban/group leave) could keep adding
attachments to it -- and deleting existing ones -- even though every sibling
message write path (``edit_message`` / ``delete_message`` /
``update_message_metadata`` / pin) re-checks membership at write time.

The non-participant path uses the same 404-equivalent ``MessageNotFoundError``
oracle as ``edit_message``/``delete_message`` so message existence cannot be
probed from outside the conversation. Legitimate authors who are still
participants keep full access.

Run with: pytest src/tests/messaging/test_attachment_participation.py -q -n 0
"""

import pytest

from src.core.messaging.exceptions import (
    MessageAccessDeniedError,
    MessageNotFoundError,
)


@pytest.mark.messaging
class TestAttachmentParticipation:
    def test_removed_author_cannot_add_attachment(
        self, db, messaging_manager, group_conversation
    ):
        group, owner, member, _member2, _messaging = group_conversation

        msg = messaging_manager.send_message(member.id, group.id, "my message")
        assert msg is not None

        # The group owner removes the author after the message was posted.
        assert messaging_manager.remove_participant(owner.id, group.id, member.id)

        with pytest.raises(MessageNotFoundError):
            messaging_manager.add_attachment(
                member.id,
                msg.id,
                "late.txt",
                "text/plain",
                5,
                "/media/late.txt",
            )

        # The rejected mutation must not have written an attachment row.
        assert messaging_manager.get_attachments(owner.id, msg.id) == []

    def test_removed_author_cannot_delete_attachment(
        self, db, messaging_manager, group_conversation
    ):
        group, owner, member, _member2, _messaging = group_conversation

        msg = messaging_manager.send_message(member.id, group.id, "my message")
        attachment = messaging_manager.add_attachment(
            member.id,
            msg.id,
            "keep.txt",
            "text/plain",
            5,
            "/media/keep.txt",
        )

        assert messaging_manager.remove_participant(owner.id, group.id, member.id)

        with pytest.raises(MessageNotFoundError):
            messaging_manager.delete_attachment(member.id, attachment.id)

        # The attachment is still there for the remaining participants.
        remaining = messaging_manager.get_attachments(owner.id, msg.id)
        assert [a.id for a in remaining] == [attachment.id]

    def test_current_author_can_still_mutate_own_attachment(
        self, db, messaging_manager, group_conversation
    ):
        """The new gate must not weaken the legitimate author path."""
        group, _owner, member, _member2, _messaging = group_conversation

        msg = messaging_manager.send_message(member.id, group.id, "my message")
        attachment = messaging_manager.add_attachment(
            member.id,
            msg.id,
            "mine.txt",
            "text/plain",
            5,
            "/media/mine.txt",
        )
        assert attachment is not None

        assert messaging_manager.delete_attachment(member.id, attachment.id) is True

    def test_non_author_participant_still_denied(
        self, db, messaging_manager, group_conversation
    ):
        """Participation alone never grants attachment mutation rights."""
        group, _owner, member, member2, _messaging = group_conversation

        msg = messaging_manager.send_message(member.id, group.id, "my message")

        with pytest.raises(MessageAccessDeniedError):
            messaging_manager.add_attachment(
                member2.id,
                msg.id,
                "other.txt",
                "text/plain",
                5,
                "/media/other.txt",
            )

    def test_removed_dm_author_cannot_add_attachment(
        self, db, messaging_manager, two_users
    ):
        """The same rule holds for a DM the author has left."""
        user1, user2 = two_users
        dm = messaging_manager.create_dm(user1.id, user2.id)
        msg = messaging_manager.send_message(user1.id, dm.id, "dm message")

        # Leaving a DM closes the conversation for its participants.
        assert messaging_manager.leave_conversation(user1.id, dm.id) is True
        assert not messaging_manager.is_participant(dm.id, user1.id)

        with pytest.raises(MessageNotFoundError):
            messaging_manager.add_attachment(
                user1.id,
                msg.id,
                "late.txt",
                "text/plain",
                5,
                "/media/late.txt",
            )
