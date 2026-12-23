"""
Messaging manager - Facade for messaging operations.

This is the refactored manager that coordinates specialized services
while maintaining backward compatibility with the existing API.
"""

from typing import Any, Dict, List, Optional, Tuple

import utils.config as config
import utils.logger as logger
from src.core.base import BaseManager, SnowflakeID
from src.core.security.hardening import parse_id

from .models import (
    Message,
    Conversation,
    Participant,
    MessageStatus,
    Attachment,
    ContentFilter,
    UserMessageSettings,
    ConversationType,
    MessageStatusType,
    ParticipantRole,
)
from .pagination import MessagePage
from .exceptions import (
    ConversationNotFoundError,
    ConversationAccessDeniedError,
    ParticipantNotFoundError,
    ParticipantLimitError,
    ConversationTypeError,
    InvalidRecipientError,
)
from .services import (
    ConversationService,
    MessageService,
    ParticipantService,
    MessageStatusService,
    AttachmentService,
    PinService,
    UserSettingsService,
    ContentFilterService,
)
from . import exceptions as _exc
from . import models as _models


class MessagingManager(BaseManager):
    """
    Core messaging manager - Facade coordinating specialized services.

    This manager provides a unified API for all messaging operations while
    delegating to specialized services for actual business logic.
    """

    # Re-expose exceptions for easy access
    MessagingError = _exc.MessagingError
    ConversationNotFoundError = _exc.ConversationNotFoundError
    ConversationAccessDeniedError = _exc.ConversationAccessDeniedError
    ConversationTypeError = _exc.ConversationTypeError
    MessageNotFoundError = _exc.MessageNotFoundError
    MessageAccessDeniedError = _exc.MessageAccessDeniedError
    ParticipantNotFoundError = _exc.ParticipantNotFoundError
    ParticipantExistsError = _exc.ParticipantExistsError
    ParticipantLimitError = _exc.ParticipantLimitError
    InvalidContentError = _exc.InvalidContentError
    ContentTooLongError = _exc.ContentTooLongError
    AttachmentError = _exc.AttachmentError
    AttachmentTooLargeError = _exc.AttachmentTooLargeError
    AttachmentLimitError = _exc.AttachmentLimitError
    RateLimitError = _exc.RateLimitError
    InvalidRecipientError = _exc.InvalidRecipientError
    PinLimitError = _exc.PinLimitError
    MessageNotPinnedError = _exc.MessageNotPinnedError
    AttachmentNotFoundError = _exc.AttachmentNotFoundError

    # Re-expose models/enums for easy access
    ConversationType = _models.ConversationType
    MessageType = _models.MessageType
    MessageStatusType = _models.MessageStatusType
    ParticipantRole = _models.ParticipantRole
    FilterAction = _models.FilterAction

    def __init__(self, db: Any, auth_module: Optional[Any] = None) -> None:
        """
        Initialize the messaging manager.

        Args:
            db: Database instance (must be connected)
            auth_module: Optional auth module for permission checks
        """
        super().__init__(db, auth_module)
        self._config = config.get("messaging", {})

        # Create tables

        # Initialize services
        self._participant_svc = ParticipantService(db)
        self._user_settings_svc = UserSettingsService(db)
        self._content_filter_svc = ContentFilterService(db)

        self._conversation_svc = ConversationService(
            db,
            self._participant_svc,
            self._user_settings_svc,
            self._content_filter_svc,
        )

        self._message_svc = MessageService(
            db,
            self._participant_svc,
            self._user_settings_svc,
            self._content_filter_svc,
        )

        self._message_status_svc = MessageStatusService(
            db,
            self._participant_svc,
            self._user_settings_svc,
        )

        self._attachment_svc = AttachmentService(
            db,
            self._participant_svc,
            self._user_settings_svc,
        )

        self._pin_svc = PinService(db, self._participant_svc)

        logger.info("Messaging module initialized")

    def _is_participant(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> bool:
        return self.is_participant(conversation_id, user_id)

    # === Conversations ===

    def create_dm(
        self,
        user_id: SnowflakeID,
        recipient_id: SnowflakeID,
        auto_create: Optional[bool] = None,
    ) -> Conversation:
        """Create or get existing DM conversation."""
        return self._conversation_svc.create_dm(user_id, recipient_id, auto_create)

    def create_group(
        self,
        owner_id: SnowflakeID,
        name: str,
        participant_ids: Optional[List[SnowflakeID]] = None,
        max_participants: Optional[int] = None,
    ) -> Conversation:
        """Create a group conversation."""
        conv = self._conversation_svc.create_group(
            owner_id, name, participant_ids, max_participants
        )

        # Send system message
        self.send_system_message(
            conv.id,
            f'Group "{name}" created',
            "group_created",
            {"creator_id": owner_id},
        )

        return conv

    def get_or_create_notes(self, user_id: SnowflakeID) -> Conversation:
        """Get or create a personal notes conversation for a user."""
        return self._conversation_svc.get_or_create_notes(user_id)

    def create_server_channel_conversation(
        self, server_id: SnowflakeID, channel_id: SnowflakeID
    ) -> Conversation:
        """Create a conversation for a server channel."""
        return self._conversation_svc.create_server_channel_conversation(
            server_id, channel_id
        )

    def create_thread_conversation(
        self, server_id: SnowflakeID, channel_id: SnowflakeID, name: str
    ) -> Conversation:
        """Create a conversation for a thread."""
        return self._conversation_svc.create_thread_conversation(
            server_id, channel_id, name
        )

    def get_conversation(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Conversation]:
        """Get a conversation by ID if user has access."""
        return self._conversation_svc.get_conversation(conversation_id, user_id)

    def conversation_exists(self, conversation_id: SnowflakeID) -> bool:
        """Membership-agnostic existence probe."""
        return self._conversation_svc.conversation_exists(conversation_id)

    def get_conversations(
        self,
        user_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        conversation_type: Optional[ConversationType] = None,
    ) -> List[Conversation]:
        """Get user's conversations with pagination."""
        return self._conversation_svc.get_conversations(
            user_id, limit, before_id, conversation_type
        )

    def update_conversation(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        name: Optional[str] = None,
        max_participants: Optional[int] = None,
    ) -> Conversation:
        """Update conversation settings."""
        return self._conversation_svc.update_conversation(
            user_id, conversation_id, name, max_participants
        )

    def delete_conversation(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> bool:
        """Delete a conversation (soft delete)."""
        return self._conversation_svc.delete_conversation(user_id, conversation_id)

    def leave_conversation(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> bool:
        """Leave a conversation."""
        result = self._conversation_svc.leave_conversation(user_id, conversation_id)

        # M14: leaving a DM (or being the last group member to leave)
        # deletes the conversation; a system message cannot be posted into
        # a deleted conversation, so only broadcast when it still exists.
        # Previously this raised ConversationNotFoundError (HTTP 500) on
        # every DM leave.
        if result and self._conversation_svc.conversation_exists(conversation_id):
            # Send system message
            self.send_system_message(
                conversation_id,
                "A user left the conversation",
                "user_left",
                {"user_id": user_id},
            )

        return result

    # === Participants ===

    def add_participant(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        participant_id: SnowflakeID,
        role: ParticipantRole = ParticipantRole.MEMBER,
    ) -> Participant:
        """Add a participant to a group conversation."""
        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        if conv_type == ConversationType.DM.value:
            raise ConversationTypeError("Cannot add participants to DM")

        # Check permission
        self._participant_svc.require_permission(
            conversation_id,
            user_id,
            [ParticipantRole.OWNER, ParticipantRole.ADMIN],
            "Only owner or admin can add participants",
        )

        # Validate participant exists
        if not self._user_settings_svc.user_exists(participant_id):
            raise InvalidRecipientError(f"User {participant_id} does not exist")

        # Check participant limit
        if conv.participant_count >= conv.max_participants:
            raise ParticipantLimitError(
                "Conversation has reached maximum participants",
                conv.max_participants,
                conv.participant_count,
            )

        # Cannot add as owner
        if role == ParticipantRole.OWNER:
            raise ConversationAccessDeniedError("Cannot add participant as owner")

        # Enforce the same DM privacy rules create_dm applies, against every
        # current member (not just the actor): an admin must not be able to
        # insert a user who blocked another member, or a none/friends-only
        # recipient, into a group outside the DM-only send gate.
        for existing_id in self._participant_svc.get_participant_ids(conversation_id):
            if existing_id != participant_id:
                self._conversation_svc.enforce_group_dm_privacy(
                    existing_id, participant_id
                )

        participant = self._participant_svc.add_participant(
            conversation_id, participant_id, role
        )

        # Send system message
        self.send_system_message(
            conversation_id,
            "A user was added to the conversation",
            "user_added",
            {"user_id": participant_id, "added_by": user_id},
        )

        return participant

    def add_participant_to_conversations(
        self,
        user_id: SnowflakeID,
        conversation_ids: List[SnowflakeID],
        role: ParticipantRole = ParticipantRole.MEMBER,
    ) -> None:
        """Add a participant to multiple conversations (for server joins)."""
        # The batch add is a public entry point that accepts arbitrary
        # conversation ids, so it must not be a back door around the DM privacy
        # enforced by create_group / add_participant. Vet group DMs against
        # every current member before the bulk insert; server channel
        # conversations (GROUP rows with a server_id) are left alone.
        # One bulk conversation read resolves the whole list; the per-row
        # rules (and the per-participant vetting of real group DMs) are
        # exactly those of enforce_conversation_dm_privacy.
        self._conversation_svc.enforce_conversations_dm_privacy(
            conversation_ids, user_id
        )
        self._participant_svc.add_user_to_multiple_conversations(
            user_id, conversation_ids, role
        )

    def remove_participant_from_conversations(
        self,
        user_id: SnowflakeID,
        conversation_ids: List[SnowflakeID],
    ) -> None:
        """Remove a participant from multiple conversations (for server leaves/kicks)."""
        self._participant_svc.remove_user_from_multiple_conversations(
            user_id, conversation_ids
        )

    def remove_participant(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        participant_id: SnowflakeID,
    ) -> bool:
        """Remove a participant from a group conversation."""
        # SECURITY: canonicalize every id to a strict int before any lookup or
        # authorization comparison. SQLite binds a coercible non-int (e.g.
        # ``"123"``) to the INTEGER columns, so a target id that *names the
        # actor* compared unequal to the int actor id in the self-removal
        # guard below. That let an owner "kick" themselves through this path,
        # which (unlike leave_conversation) neither transfers ownership nor
        # deletes a last-member group -- leaving owner_id pointing at a
        # non-participant with no OWNER-role participant left (an orphan no one
        # can delete or rename). Reject anything that is not a plain snowflake
        # integer instead of letting SQLite's affinity decide.
        user_id = parse_id(user_id, "user_id")
        conversation_id = parse_id(conversation_id, "conversation_id")
        participant_id = parse_id(participant_id, "participant_id")

        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        if conv_type == ConversationType.DM.value:
            raise ConversationTypeError("Cannot remove participants from DM")

        actor = self._participant_svc.get_participant(conversation_id, user_id)
        if not actor:
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        target = self._participant_svc.get_participant(conversation_id, participant_id)
        if not target:
            raise ParticipantNotFoundError("Participant not found")

        # Permission checks
        if actor.role == ParticipantRole.OWNER:
            if participant_id == user_id:
                raise ConversationAccessDeniedError(
                    "Owner cannot remove themselves, use leave instead"
                )
        elif actor.role == ParticipantRole.ADMIN:
            if target.role in [ParticipantRole.OWNER, ParticipantRole.ADMIN]:
                raise ConversationAccessDeniedError(
                    "Admin cannot remove owner or other admins"
                )
        else:
            raise ConversationAccessDeniedError(
                "Only owner or admin can remove participants"
            )

        self._participant_svc.remove_participant(conversation_id, participant_id)

        # Send system message
        self.send_system_message(
            conversation_id,
            "A user was removed from the conversation",
            "user_removed",
            {"user_id": participant_id, "removed_by": user_id},
        )

        return True

    def update_participant_role(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        participant_id: SnowflakeID,
        role: ParticipantRole,
    ) -> Participant:
        """Update a participant's role."""
        # SECURITY: same strict-id canonicalization as remove_participant. A
        # coercible non-int target id that names the actor compared unequal to
        # the int actor id and bypassed the "Cannot change own role" guard,
        # letting an owner demote themselves and strand the group with a stale
        # owner_id and no OWNER-role participant. Fail closed on non-ints.
        user_id = parse_id(user_id, "user_id")
        conversation_id = parse_id(conversation_id, "conversation_id")
        participant_id = parse_id(participant_id, "participant_id")

        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        if conv_type == ConversationType.DM.value:
            raise ConversationTypeError("Cannot change roles in DM")

        actor = self._participant_svc.get_participant(conversation_id, user_id)
        if not actor:
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        target = self._participant_svc.get_participant(conversation_id, participant_id)
        if not target:
            raise ParticipantNotFoundError("Participant not found")

        # Only owner can change roles
        if actor.role != ParticipantRole.OWNER:
            raise ConversationAccessDeniedError("Only owner can change roles")

        if user_id == participant_id:
            raise ConversationAccessDeniedError("Cannot change own role")

        if role == ParticipantRole.OWNER:
            raise ConversationAccessDeniedError(
                "Cannot assign owner role, use transfer ownership"
            )

        return self._participant_svc.update_role(conversation_id, participant_id, role)

    def get_participants(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> List[Participant]:
        """Get all participants in a conversation."""
        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        return self._participant_svc.get_all_participants(conversation_id)

    def get_participant_ids(self, conversation_id: SnowflakeID) -> List[SnowflakeID]:
        """Get all participant user IDs (internal use for event routing)."""
        return self._participant_svc.get_participant_ids(conversation_id)

    def mute_conversation(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        muted: bool = True,
        until: Optional[int] = None,
    ) -> bool:
        """Mute or unmute a conversation for a user."""
        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        self._participant_svc.update_mute(conversation_id, user_id, muted, until)
        return True

    # === Messages ===

    def send_message(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        content: str,
        message_type: MessageType = MessageType.TEXT,
        reply_to_id: Optional[SnowflakeID] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        embeds: Optional[List[Dict[str, Any]]] = None,
        webhook_id: Optional[SnowflakeID] = None,
    ) -> Message:
        """Send a message to a conversation."""
        return self._message_svc.send_message(
            user_id=user_id,
            conversation_id=conversation_id,
            content=content,
            message_type=message_type,
            reply_to_id=reply_to_id,
            attachments=attachments,
            embeds=embeds,
            webhook_id=webhook_id,
        )

    def edit_message(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        content: str,
        expected_edited_at: Optional[int] = None,
    ) -> Message:
        """Edit a message (own messages only)."""
        return self._message_svc.edit_message(
            user_id, message_id, content, expected_edited_at=expected_edited_at
        )

    def update_message_metadata(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        metadata: Optional[Dict[str, Any]],
        merge: bool = True,
    ) -> Message:
        return self._message_svc.update_message_metadata(
            user_id, message_id, metadata, merge
        )

    def automod_remove_message(
        self,
        message_id: SnowflakeID,
        violation_id: Optional[SnowflakeID] = None,
        rule_name: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Optional[Message]:
        """Replace a message with an AutoMod removal placeholder (system op)."""
        return self._message_svc.automod_remove_message(
            message_id, violation_id, rule_name, reason
        )

    def delete_message(
        self, user_id: SnowflakeID, message_id: SnowflakeID, hard_delete: bool = False
    ) -> bool:
        """Delete a message."""
        return self._message_svc.delete_message(user_id, message_id, hard_delete)

    def delete_messages_bulk(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        message_ids: List[SnowflakeID],
    ) -> List[int]:
        """Bulk-delete messages from a channel.

        Only messages the caller is permitted to delete (author, conversation
        OWNER/ADMIN, or server ``messages.manage`` moderator) AND that belong
        to the requested channel (its linked conversation) are removed.
        Returns the list of message IDs that were actually deleted so the
        caller can broadcast a precise event.

        Delegates to the message service's bulk-delete (which scopes every
        candidate to the requested channel and skips messages the caller may
        not delete or missing messages) rather than looping the single-delete
        path that raises on the first failure.
        """
        requested = [int(m) for m in message_ids]
        result = self._message_svc.delete_messages_bulk(
            user_id, requested, conversation_id=int(channel_id)
        )
        return result.get("deleted_ids", [])

    def get_message(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> Optional[Message]:
        """Get a single message by ID."""
        return self._message_svc.get_message(user_id, message_id)

    def get_messages_by_ids(
        self, user_id: SnowflakeID, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, Message]:
        """Batch-load viewable messages by ID (bounded IN chunks)."""
        return self._message_svc.get_messages_by_ids(user_id, message_ids)

    def get_messages(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        after_id: Optional[SnowflakeID] = None,
    ) -> List[Message]:
        """Get messages from a conversation with cursor pagination."""
        messages = self._message_svc.get_messages(
            user_id, conversation_id, limit, before_id, after_id
        )

        # Enrich with status info
        if messages:
            message_ids = [m.id for m in messages]
            status_map = self._message_status_svc.get_batch_status_info(
                user_id, message_ids
            )

            for msg in messages:
                stats = status_map.get(msg.id, {})
                msg.status = stats.get("status", MessageStatusType.SENT)
                msg.delivery_count = stats.get("delivery_count", 0)
                msg.read_count = stats.get("read_count", 0)
                # Ensure we handle user_id comparison robustly
                msg.read = msg.status == MessageStatusType.READ or str(
                    msg.author_id
                ) == str(user_id)

        return messages

    def get_recent_message_context(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        """Lightweight read-only message context for automod fast checks.

        Same participation/live-read gates and row order as
        :meth:`get_messages`, without status enrichment (no per-message status
        batch query), pin/attachment hydration or cache write-back. Callers
        that only inspect author/timestamp/content should use this instead of
        a full listing.
        """
        return self._message_svc.get_recent_message_context(
            user_id, conversation_id, limit
        )

    def get_messages_page(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        limit: int = 50,
        cursor: Optional[str] = None,
    ) -> MessagePage:
        """Get one keyset page of messages (no OFFSET scans)."""
        return self._message_svc.get_messages_page(
            user_id, conversation_id, limit, cursor
        )

    def search_messages(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        query: str,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        after_id: Optional[SnowflakeID] = None,
    ) -> List[Message]:
        """Search for messages in a conversation."""
        messages = self._message_svc.search_messages(
            user_id, conversation_id, query, limit, before_id, after_id
        )

        # Enrich with status info
        if messages:
            message_ids = [m.id for m in messages]
            status_map = self._message_status_svc.get_batch_status_info(
                user_id, message_ids
            )

            for msg in messages:
                stats = status_map.get(msg.id, {})
                msg.status = stats.get("status", MessageStatusType.SENT)
                msg.delivery_count = stats.get("delivery_count", 0)
                msg.read_count = stats.get("read_count", 0)
                # Ensure we handle user_id comparison robustly
                msg.read = msg.status == MessageStatusType.READ or str(
                    msg.author_id
                ) == str(user_id)

        return messages

    def send_system_message(
        self,
        conversation_id: SnowflakeID,
        content: str,
        event_type: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Message:
        """Send a system message."""
        msg = self._message_svc.send_system_message(
            conversation_id, content, event_type, metadata
        )

        # Update conversation's last message
        self._conversation_svc.update_last_message(
            conversation_id, msg.id, msg.created_at
        )

        return msg

    # === Message Status ===

    def mark_delivered(
        self, user_id: SnowflakeID, message_ids: List[SnowflakeID]
    ) -> int:
        """Mark messages as delivered."""
        return self._message_status_svc.mark_delivered(user_id, message_ids)

    def mark_read(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        up_to_message_id: Optional[SnowflakeID] = None,
    ) -> int:
        """Mark messages as read."""
        return self._message_status_svc.mark_read(
            user_id, conversation_id, up_to_message_id
        )

    def mark_read_bulk(
        self,
        user_id: SnowflakeID,
        updates: List[Tuple[SnowflakeID, Optional[SnowflakeID]]],
    ) -> Dict[SnowflakeID, int]:
        """Mark messages read across many channels in bounded round trips."""
        return self._message_status_svc.mark_read_bulk(user_id, updates)

    def get_last_read(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> Dict[str, Any]:
        """Get the last read position for a user in a conversation."""
        return self._message_status_svc.get_last_read(user_id, conversation_id)

    def mark_unread(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        up_to_message_id: Optional[SnowflakeID] = None,
    ) -> int:
        """Mark messages as unread."""
        return self._message_status_svc.mark_unread(
            user_id, conversation_id, up_to_message_id
        )

    def mark_all_server_read(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
    ) -> int:
        """Mark all channels in a server as read."""
        return self._message_status_svc.mark_all_server_read(user_id, server_id)

    def get_unread_count(
        self, user_id: SnowflakeID, conversation_id: Optional[SnowflakeID] = None
    ) -> Dict[SnowflakeID, int]:
        """Get unread message counts."""
        return self._message_status_svc.get_unread_count(user_id, conversation_id)

    def get_message_status(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> List[MessageStatus]:
        """Get delivery/read status for a message (sender only)."""
        return self._message_status_svc.get_message_status(user_id, message_id)

    def get_reader_ids(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> List[SnowflakeID]:
        """Get IDs of users who have read a message (sender only)."""
        return self._message_status_svc.get_reader_ids(user_id, message_id)

    def get_batch_reader_ids(
        self, user_id: SnowflakeID, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, List[SnowflakeID]]:
        """Get IDs of users who have read messages (batch, sender only)."""
        return self._message_status_svc.get_batch_reader_ids(user_id, message_ids)

    # === Pins ===

    def pin_message(self, user_id: SnowflakeID, message_id: SnowflakeID) -> bool:
        """Pin a message in its conversation."""
        return self._pin_svc.pin_message(user_id, message_id)

    def unpin_message(self, user_id: SnowflakeID, message_id: SnowflakeID) -> bool:
        """Unpin a message."""
        return self._pin_svc.unpin_message(user_id, message_id)

    def get_pinned_messages(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        limit: int = 200,
    ) -> List[Message]:
        """Get the most recently pinned messages in a conversation (bounded)."""
        return self._pin_svc.get_pinned_messages(user_id, conversation_id, limit)

    # === Content Filtering ===

    def get_user_filter_settings(self, user_id: SnowflakeID) -> ContentFilter:
        """Get user's content filter settings."""
        return self._content_filter_svc.get_filter_settings(user_id)

    def update_user_filter_settings(
        self,
        user_id: SnowflakeID,
        profanity_filter: Optional[bool] = None,
        nsfw_filter: Optional[bool] = None,
        spoiler_click_to_reveal: Optional[bool] = None,
        custom_blocked_words: Optional[List[str]] = None,
        filter_action: Optional[_models.FilterAction] = None,
    ) -> ContentFilter:
        """Update user's content filter settings."""
        return self._content_filter_svc.update_filter_settings(
            user_id,
            profanity_filter,
            nsfw_filter,
            spoiler_click_to_reveal,
            custom_blocked_words,
            filter_action,
        )

    # === User Message Settings ===

    def get_user_message_settings(self, user_id: SnowflakeID) -> UserMessageSettings:
        """Get user's message settings."""
        return self._user_settings_svc.get_message_settings(user_id)

    def update_user_message_settings(
        self,
        user_id: SnowflakeID,
        allow_dms_from: Optional[str] = None,
        auto_create_dms: Optional[bool] = None,
        max_message_length: Optional[int] = None,
        max_attachment_size: Optional[int] = None,
        max_attachments_per_message: Optional[int] = None,
        read_receipts_enabled: Optional[bool] = None,
        typing_indicators_enabled: Optional[bool] = None,
        compact_messages_enabled: Optional[bool] = None,
    ) -> UserMessageSettings:
        """Update user's message settings."""
        return self._user_settings_svc.update_message_settings(
            user_id,
            allow_dms_from,
            auto_create_dms,
            max_message_length,
            max_attachment_size,
            max_attachments_per_message,
            read_receipts_enabled,
            typing_indicators_enabled,
            compact_messages_enabled,
        )

    # === Attachments ===

    def add_attachment(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        filename: str,
        content_type: str,
        size: int,
        url: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Attachment:
        """Add an attachment to a message."""
        return self._attachment_svc.add_attachment(
            user_id, message_id, filename, content_type, size, url, metadata
        )

    def get_attachments(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> List[Attachment]:
        """Get attachments for a message."""
        return self._attachment_svc.get_attachments(user_id, message_id)

    def delete_attachment(
        self, user_id: SnowflakeID, attachment_id: SnowflakeID
    ) -> bool:
        """Delete an attachment."""
        return self._attachment_svc.delete_attachment(user_id, attachment_id)

    # === Internal helpers for backward compatibility ===

    def is_participant(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> bool:
        """Check if user is a participant."""
        return self._participant_svc.is_participant(conversation_id, user_id)

    def _get_participant(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Participant]:
        """Get participant record (for backward compatibility)."""
        return self._participant_svc.get_participant(conversation_id, user_id)

    def _get_message_raw(self, message_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get raw message row (for backward compatibility)."""
        return self._message_svc.get_message_raw(message_id)
