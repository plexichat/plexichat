"""An unrecognized ``allow_dms_from`` value must never open DMs.

``allow_dms_from`` is the "who can DM me" privacy control. The gates in
``create_dm``, the group-DM participant gate and the send-time recipient gate
only special-cased the exact strings ``none`` and ``friends``, so any other
stored value (a legacy row, a typo, a client that sent ``"no"``/``"Nobody"``)
fell through as if the recipient had chosen ``everyone``. A privacy setting
must fail CLOSED: an unreadable or unrecognized policy denies DMs.

Run with:

    pytest src/tests/messaging/test_dm_privacy_unknown_policy_fail_closed.py -q -n 0
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.messages import MessagingSettingsUpdateRequest
from src.core.messaging.exceptions import ConversationAccessDeniedError

UNKNOWN_POLICY = "nobody"


@pytest.fixture
def wired_relationships(db):
    """Expose a real relationships manager, then restore global state."""
    from src.core import relationships

    previous_manager = relationships._manager
    previous_setup = relationships._setup_complete
    relationships.setup(db)
    try:
        yield relationships
    finally:
        relationships._manager = previous_manager
        relationships._setup_complete = previous_setup


def _store_raw_policy(messaging_manager, user_id, value=UNKNOWN_POLICY):
    """Persist ``value`` directly (bypassing service validation), then evict cache."""
    svc = messaging_manager._user_settings_svc
    current = svc.get_message_settings(user_id)
    repo = svc._repo
    if repo.message_settings_exists(user_id):
        repo.update_message_settings(
            user_id,
            value,
            current.auto_create_dms,
            current.max_message_length,
            current.max_attachment_size,
            current.max_attachments_per_message,
            current.read_receipts_enabled,
            current.typing_indicators_enabled,
            current.compact_messages_enabled,
        )
    else:
        repo.create_message_settings(
            user_id,
            allow_dms_from=value,
            auto_create_dms=current.auto_create_dms,
            max_message_length=current.max_message_length,
            max_attachment_size=current.max_attachment_size,
            max_attachments_per_message=current.max_attachments_per_message,
            read_receipts_enabled=current.read_receipts_enabled,
            typing_indicators_enabled=current.typing_indicators_enabled,
            compact_messages_enabled=current.compact_messages_enabled,
        )
    svc._cache_invalidate(("msg_settings", user_id))


@pytest.mark.messaging
class TestUnknownDmPolicyFailsClosed:
    def test_create_dm_denies_unknown_policy(
        self, messaging_manager, wired_relationships, two_users
    ):
        sender, recipient = two_users
        _store_raw_policy(messaging_manager, recipient.id)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.create_dm(sender.id, recipient.id)

    def test_send_into_existing_dm_denies_unknown_policy(
        self, messaging_manager, wired_relationships, two_users
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        _store_raw_policy(messaging_manager, recipient.id)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.send_message(sender.id, dm.id, "let me in")

    def test_group_dm_gate_denies_unknown_policy(
        self, messaging_manager, wired_relationships, two_users
    ):
        owner, other = two_users
        _store_raw_policy(messaging_manager, other.id)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.create_group(owner.id, "group", [other.id])

    def test_service_rejects_unknown_policy(self, messaging_manager, test_user):
        svc = messaging_manager._user_settings_svc

        with pytest.raises(ValueError):
            svc.update_message_settings(test_user.id, allow_dms_from=UNKNOWN_POLICY)

        assert svc.get_message_settings(test_user.id).allow_dms_from == "everyone"

    def test_api_schema_rejects_unknown_policy(self):
        with pytest.raises(ValidationError):
            MessagingSettingsUpdateRequest.model_validate(
                {"allow_dms_from": UNKNOWN_POLICY}
            )
