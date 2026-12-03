"""Per-send DM gates must resolve shared lookups only once.

``send_message`` runs two DM gates back to back: the block-pair gate and the
recipient-privacy gate. Both used to re-fetch the same conversation row (a
correlated participant-count query) and the same participant-id list, so every
DM send paid those reads twice. They now share a short-lived per-request dict.
This guard pins the budget to one read of each while the gates keep the exact
same fail-closed checks.

Run with: pytest src/tests/messaging/test_send_dm_gate_shared_lookup.py -q
"""

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError


@pytest.mark.messaging
class TestSendDmGateSharedLookup:
    def test_two_dm_gates_resolve_row_and_participants_once(
        self, db, messaging_manager, two_users
    ):
        user1, user2 = two_users
        dm = messaging_manager.create_dm(user1.id, user2.id)

        # The manager delegates send_message to its MessageService; patch the
        # exact repo/service instances the two gates read from.
        conv_repo = messaging_manager._message_svc._conversation_repo
        participant_svc = messaging_manager._participant_svc
        real_conv_get = conv_repo.get_by_id
        real_participants = participant_svc.get_participant_ids
        calls = {"conv": 0, "participants": 0}

        def spy_conv(conv_id):
            if str(conv_id) == str(dm.id):
                calls["conv"] += 1
            return real_conv_get(conv_id)

        def spy_participants(conv_id, *args, **kwargs):
            if str(conv_id) == str(dm.id):
                calls["participants"] += 1
            return real_participants(conv_id, *args, **kwargs)

        conv_repo.get_by_id = spy_conv
        participant_svc.get_participant_ids = spy_participants
        try:
            messaging_manager.send_message(user1.id, dm.id, "hello")
        finally:
            conv_repo.get_by_id = real_conv_get
            participant_svc.get_participant_ids = real_participants

        assert calls["conv"] == 1, (
            "the two DM gates must share one conversation-row read per send; "
            f"got {calls['conv']}"
        )
        assert calls["participants"] == 1, (
            "the two DM gates must share one participant-id read per send; "
            f"got {calls['participants']}"
        )

    def test_shared_cache_does_not_weaken_block_denial(
        self, db, messaging_manager, two_users
    ):
        """The cached row/participants must not disable the fail-closed gates."""
        from src.core import relationships

        previous_manager = relationships._manager
        previous_setup = relationships._setup_complete
        relationships.setup(db)
        try:
            user1, user2 = two_users
            dm = messaging_manager.create_dm(user1.id, user2.id)
            relationships.block_user(user2.id, user1.id)
            with pytest.raises(ConversationAccessDeniedError):
                messaging_manager.send_message(user1.id, dm.id, "blocked")
        finally:
            relationships._manager = previous_manager
            relationships._setup_complete = previous_setup
