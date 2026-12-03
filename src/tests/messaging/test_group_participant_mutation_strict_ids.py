"""Regression: strict-int ids on DM/group participant mutations.

The single-removal and role-change gates compare the actor id and the target
id with a loose ``==``. SQLite binds a coercible non-int (``"123"``) to the
INTEGER participant columns, so a target id naming the actor could pass the
role lookup yet compare *unequal* to the int actor id. An owner could then
"kick" themselves (or demote themselves) through a path that never transfers
ownership or deletes a last-member group, leaving an orphaned conversation:
``owner_id`` points at a non-participant and no OWNER-role participant remains.

These tests are non-vacuous: against unfixed code the string-id calls return
success and leave the group orphaned.
"""

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.models import ParticipantRole
from src.core.security.hardening import HardeningViolation


@pytest.mark.messaging
class TestGroupParticipantMutationStrictIds:
    def test_owner_cannot_self_remove_via_coercible_string_id(
        self, db, messaging_manager, three_users
    ):
        owner, m1, m2 = three_users
        group = messaging_manager.create_group(owner.id, "G", [m1.id, m2.id])

        with pytest.raises((HardeningViolation, ConversationAccessDeniedError)):
            messaging_manager.remove_participant(owner.id, group.id, str(owner.id))

        assert owner.id in messaging_manager.get_participant_ids(group.id)
        row = db.fetch_one(
            "SELECT owner_id, deleted FROM msg_conversations WHERE id = ?", (group.id,)
        )
        assert row["owner_id"] == owner.id
        assert row["deleted"] == 0
        # The group is still governable: the real owner can delete it.
        assert messaging_manager.delete_conversation(owner.id, group.id) is True

    def test_owner_cannot_self_demote_via_coercible_string_id(
        self, db, messaging_manager, three_users
    ):
        owner, m1, m2 = three_users
        group = messaging_manager.create_group(owner.id, "G", [m1.id, m2.id])

        with pytest.raises((HardeningViolation, ConversationAccessDeniedError)):
            messaging_manager.update_participant_role(
                owner.id, group.id, str(owner.id), ParticipantRole.MEMBER
            )

        actor = messaging_manager._participant_svc.get_participant(group.id, owner.id)
        assert actor is not None and actor.role == ParticipantRole.OWNER
        row = db.fetch_one(
            "SELECT owner_id FROM msg_conversations WHERE id = ?", (group.id,)
        )
        assert row["owner_id"] == owner.id

    @pytest.mark.parametrize(
        "transform",
        [
            lambda oid: str(oid),  # canonical decimal string -- the bypass
            lambda oid: f"+{oid}",
            lambda oid: f" {oid} ",
            lambda oid: f"0{oid}",
        ],
    )
    def test_coercible_string_self_id_is_never_a_removal(
        self, messaging_manager, three_users, transform
    ):
        """Every SQLite-coercible spelling of the actor id must fail closed."""
        owner, m1, m2 = three_users
        group = messaging_manager.create_group(owner.id, "G", [m1.id, m2.id])

        with pytest.raises((HardeningViolation, ConversationAccessDeniedError)):
            messaging_manager.remove_participant(
                owner.id, group.id, transform(owner.id)
            )
        assert owner.id in messaging_manager.get_participant_ids(group.id)

    def test_int_self_remove_and_self_demote_still_blocked(
        self, messaging_manager, three_users
    ):
        """Pre-existing strict-int guards must remain intact (non-vacuity)."""
        owner, m1, m2 = three_users
        group = messaging_manager.create_group(owner.id, "G", [m1.id, m2.id])

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.remove_participant(owner.id, group.id, owner.id)
        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.update_participant_role(
                owner.id, group.id, owner.id, ParticipantRole.MEMBER
            )
        assert owner.id in messaging_manager.get_participant_ids(group.id)

    def test_legitimate_owner_kick_still_works(self, messaging_manager, three_users):
        owner, m1, m2 = three_users
        group = messaging_manager.create_group(owner.id, "G", [m1.id, m2.id])
        assert messaging_manager.remove_participant(owner.id, group.id, m1.id) is True
        assert set(messaging_manager.get_participant_ids(group.id)) == {
            owner.id,
            m2.id,
        }

    def test_last_owner_leave_deletes_group(self, messaging_manager, test_user):
        group = messaging_manager.create_group(test_user.id, "Solo")
        assert messaging_manager.leave_conversation(test_user.id, group.id) is True
        assert messaging_manager.conversation_exists(group.id) is False

    def test_non_owners_cannot_mutate_group(self, messaging_manager, three_users):
        owner, member, victim = three_users
        group = messaging_manager.create_group(owner.id, "G", [member.id, victim.id])

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.remove_participant(member.id, group.id, victim.id)
        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.update_participant_role(
                member.id, group.id, victim.id, ParticipantRole.ADMIN
            )
        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.update_conversation(member.id, group.id, name="owned")
