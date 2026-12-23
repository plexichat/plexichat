"""
Conversation service - Business logic for conversations.
"""

from typing import Any, Dict, List, Optional

from ..models import (
    Conversation,
    ConversationType,
    ParticipantRole,
    normalize_allow_dms_from,
)
from ..repositories.conversation import ConversationRepository
from ..exceptions import (
    ConversationNotFoundError,
    ConversationAccessDeniedError,
    ConversationTypeError,
    InvalidRecipientError,
    ParticipantLimitError,
    InvalidContentError,
)
from .base import (
    BaseService,
    _get_relationships_module,
    get_encrypt_messages_default,
)
from .participant import ParticipantService
from .user_settings import UserSettingsService
from .content_filter import ContentFilterService
from src.core.base import SnowflakeID
from src.core.database import (
    invalidate_pattern,
    cache_get,
    cache_set,
    valkey_available,
)
import utils.logger as logger


class ConversationService(BaseService):
    """Service for conversation operations."""

    def __init__(
        self,
        db: Any,
        participant_service: ParticipantService,
        user_settings_service: UserSettingsService,
        content_filter_service: ContentFilterService,
    ) -> None:
        super().__init__(db)
        self._repo = ConversationRepository(db)
        self._participant_svc = participant_service
        self._user_settings_svc = user_settings_service
        self._content_filter_svc = content_filter_service

    def create_dm(
        self,
        user_id: SnowflakeID,
        recipient_id: SnowflakeID,
        auto_create: Optional[bool] = None,
    ) -> Conversation:
        """Create or get existing DM conversation."""
        if user_id == recipient_id:
            raise InvalidRecipientError("Cannot create DM with yourself")

        # Validate recipient exists
        if not self._user_settings_svc.user_exists(recipient_id):
            raise InvalidRecipientError("Recipient does not exist")

        # Check recipient's DM settings
        recipient_settings = self._user_settings_svc.get_message_settings(recipient_id)

        # Enforce relationship-based DM privacy rules (blocks, friends-only).
        # These checks MUST NOT fail open when the optional relationships
        # module is unavailable: a block is still authoritative in the
        # database, and a friends-only recipient cannot be verified as having
        # a friend without the relationship source.
        relationships = _get_relationships_module()
        if relationships is not None:
            if relationships.is_blocked_by_either(user_id, recipient_id):
                raise ConversationAccessDeniedError("Recipient does not accept DMs")
        else:
            # Fallback to the authoritative block table so a partial outage of
            # the relationships module cannot reopen DMs to a blocked pair.
            # The probe itself must fail CLOSED: if it raises we have no proof
            # the pair is unblocked, so deny rather than silently skipping the
            # check (which let a blocked pair open a fresh DM during a DB
            # hiccup). Mirror the send path's contract for the same fallback.
            try:
                blocked_row = self._db.fetch_one(
                    "SELECT 1 AS ok FROM rel_blocked WHERE "
                    "(blocker_id = ? AND blocked_id = ?) OR "
                    "(blocker_id = ? AND blocked_id = ?)",
                    (user_id, recipient_id, recipient_id, user_id),
                )
            except Exception as e:
                logger.warning(
                    f"DM block fallback lookup failed for ({user_id}, {recipient_id}) "
                    f"(failing closed): {e}"
                )
                raise ConversationAccessDeniedError(
                    "Recipient does not accept DMs"
                ) from e
            if blocked_row is not None:
                raise ConversationAccessDeniedError("Recipient does not accept DMs")

        dm_policy = normalize_allow_dms_from(recipient_settings.allow_dms_from)
        if dm_policy == "friends":
            if relationships is None:
                # No way to prove the requester is a friend: fail closed.
                raise ConversationAccessDeniedError("Recipient does not accept DMs")
            friend_ids = relationships.get_friend_ids(recipient_id)
            if user_id not in {int(fid) for fid in (friend_ids or [])}:
                raise ConversationAccessDeniedError("Recipient does not accept DMs")

        if dm_policy == "none":
            raise ConversationAccessDeniedError("Recipient does not accept DMs")

        # Check if DM already exists (with caching)
        u1, u2 = min(user_id, recipient_id), max(user_id, recipient_id)
        cache_key = f"dm_lookup:{u1}:{u2}"
        existing_id = cache_get(cache_key) if valkey_available() else None

        if not existing_id:
            existing_id = self._repo.get_dm_lookup(user_id, recipient_id)
            if existing_id and valkey_available():
                cache_set(cache_key, existing_id, ttl=3600)

        if existing_id:
            conv = self.get_conversation(existing_id, user_id)
            if conv:
                return conv

        # Check auto-create setting
        should_create = (
            auto_create
            if auto_create is not None
            else self._get_config("dm_auto_create", True)
        )

        if not should_create:
            raise ConversationNotFoundError(
                "DM does not exist and auto-create is disabled"
            )

        # Create new DM
        now = self._get_timestamp()
        conv_id = self._generate_id()
        encrypted = get_encrypt_messages_default()

        self._repo.create(
            conv_id,
            ConversationType.DM,
            now,
            max_participants=2,
            encrypted=encrypted,
        )

        # Add participants
        for uid in [user_id, recipient_id]:
            self._participant_svc.add_participant(conv_id, uid, ParticipantRole.MEMBER)

        # Create DM lookup. Two users creating the same DM concurrently both
        # miss the lookup read above and both insert; the UNIQUE(user1,user2)
        # constraint makes the loser raise here. H4: previously that escaped
        # as an unhandled IntegrityError -> HTTP 500 instead of returning the
        # winner's conversation. Re-query on a unique collision and return the
        # existing DM (the fresh conversation row is a harmless orphan that
        # the winner's lookup now supersedes).
        lookup_id = self._generate_id()
        try:
            self._repo.create_dm_lookup(lookup_id, user_id, recipient_id, conv_id)
            if valkey_available():
                cache_set(cache_key, conv_id, ttl=3600)
        except Exception:
            # M13: the concurrent-create race surfaces as a driver-specific
            # IntegrityError whose message text varies across backends
            # ("UNIQUE constraint failed", "duplicate key", "SQLSTATE 23505",
            # ...). Sniffing the message is brittle; instead recover by
            # re-querying the lookup — if a concurrent create won the race the
            # row exists and its conversation is returned, otherwise the
            # original error is re-raised unchanged.
            existing_id = self._repo.get_dm_lookup(user_id, recipient_id)
            if existing_id and valkey_available():
                cache_set(cache_key, existing_id, ttl=3600)
            if existing_id is not None:
                conv = self.get_conversation(existing_id, user_id)
                if conv:
                    logger.debug(
                        f"DM {existing_id} already existed; returning winner's "
                        f"conversation for {user_id}/{recipient_id}"
                    )
                    return conv
            raise

        logger.debug(
            f"Created DM conversation {conv_id} between {user_id} and {recipient_id}"
        )

        conv = self.get_conversation(conv_id, user_id)
        if conv is None:
            raise ConversationNotFoundError(
                f"Failed to retrieve created conversation {conv_id}"
            )
        return conv

    def enforce_group_dm_privacy(
        self, initiator_id: SnowflakeID, participant_id: SnowflakeID
    ) -> None:
        """Fail-closed DM-privacy gate for adding a user to a group DM."""
        relationships = _get_relationships_module()
        if relationships is not None:
            if relationships.is_blocked_by_either(initiator_id, participant_id):
                raise ConversationAccessDeniedError("Recipient does not accept DMs")
        else:
            try:
                blocked_row = self._db.fetch_one(
                    "SELECT 1 AS ok FROM rel_blocked WHERE "
                    "(blocker_id = ? AND blocked_id = ?) OR "
                    "(blocker_id = ? AND blocked_id = ?)",
                    (initiator_id, participant_id, participant_id, initiator_id),
                )
            except Exception as e:
                logger.warning(
                    f"Group DM block fallback lookup failed for "
                    f"({initiator_id}, {participant_id}) (failing closed): {e}"
                )
                raise ConversationAccessDeniedError(
                    "Recipient does not accept DMs"
                ) from e
            if blocked_row is not None:
                raise ConversationAccessDeniedError("Recipient does not accept DMs")

        # DM settings belong to each party, so vet the pair in BOTH
        # directions. create_group already calls this gate once per ordered
        # pair, so this is a no-op there; add_participant, however, calls it
        # only as (existing_member, newcomer), and without the reverse check
        # an owner/admin could insert a participant next to an existing
        # member who opted out of DMs (none / friends-only non-friend).
        for sender_id, recipient_id in (
            (initiator_id, participant_id),
            (participant_id, initiator_id),
        ):
            settings = self._user_settings_svc.get_message_settings(recipient_id)
            policy = normalize_allow_dms_from(settings.allow_dms_from)
            if policy == "none":
                raise ConversationAccessDeniedError("Recipient does not accept DMs")
            if policy == "friends":
                if relationships is None:
                    raise ConversationAccessDeniedError("Recipient does not accept DMs")
                friend_ids = relationships.get_friend_ids(recipient_id)
                if int(sender_id) not in {int(fid) for fid in (friend_ids or [])}:
                    raise ConversationAccessDeniedError("Recipient does not accept DMs")

    def _enforce_conversation_row_dm_privacy(
        self,
        row: Optional[Dict[str, Any]],
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
    ) -> None:
        """Apply the batch-add privacy rules to one already-loaded row.

        Shared by the point and bulk gates so both make the exact same
        decision: the row is the only input besides the ids, and ``None``
        (missing/deleted conversation) is a no-op because the batch insert
        surfaces the missing row itself.
        """
        if row is None:
            # No roster to vet; the batch insert surfaces the missing row.
            return

        conv_type = row.get("conversation_type")
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        # A DM is strictly two-party. The single-add path rejects DMs outright;
        # the batch path must not become a back door that appends a third member
        # (who would then read/send in a conversation they were never invited
        # to). Fail closed on any DM-type row before the bulk insert.
        if conv_type == ConversationType.DM.value:
            raise ConversationTypeError("Cannot add participants to DM")

        if conv_type != ConversationType.GROUP.value:
            return

        metadata = self._repo._json_loads(row.get("metadata"))
        if isinstance(metadata, dict) and metadata.get("server_id"):
            return  # server channel, not a group DM

        for existing_id in self._participant_svc.get_participant_ids(conversation_id):
            if existing_id != user_id:
                self.enforce_group_dm_privacy(existing_id, user_id)

    def enforce_conversation_dm_privacy(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> None:
        """Fail-closed DM-privacy gate for the batch participant-add path.

        ``add_participant_to_conversations`` inserts a user into arbitrary
        conversation ids without the per-pair checks that ``create_group`` and
        ``add_participant`` apply. A group DM id handed to that public API would
        otherwise re-admit a blocked / ``none`` / friends-only-excluded user.

        Server channel conversations are also GROUP rows, but they are backed
        by a ``server_id`` and admit members via server membership, not DM
        privacy; those are skipped. Anything else GROUP-shaped is treated as a
        group DM, including rows with unreadable metadata, so a malformed row
        can never downgrade the check.
        """
        row = self._repo.get_by_id(conversation_id)
        self._enforce_conversation_row_dm_privacy(row, conversation_id, user_id)

    def enforce_conversations_dm_privacy(
        self, conversation_ids: List[SnowflakeID], user_id: SnowflakeID
    ) -> None:
        """Bulk form of :meth:`enforce_conversation_dm_privacy`.

        A server join hands this gate every text channel's conversation at
        once, and the point form re-read the same conversation row for each
        one -- N point SELECTs (each with a correlated participant count)
        inside the join's write transaction. Resolve all rows with one
        bounded ``IN`` read and then apply the identical per-row rules in the
        caller's order, so the first offending id raises exactly the error
        the sequential form raised. Ids the bulk reader cannot key (anything
        that is not a plain integer) keep the point-query fallback, so their
        behaviour is unchanged.
        """
        ids = list(conversation_ids or ())
        if not ids:
            return
        rows = self._repo.get_by_ids(ids)
        for conversation_id in ids:
            try:
                row = rows.get(int(conversation_id))
            except (TypeError, ValueError):
                row = self._repo.get_by_id(conversation_id)
            self._enforce_conversation_row_dm_privacy(row, conversation_id, user_id)

    def create_group(
        self,
        owner_id: SnowflakeID,
        name: str,
        participant_ids: Optional[List[SnowflakeID]] = None,
        max_participants: Optional[int] = None,
    ) -> Conversation:
        """Create a group conversation."""
        # Validate name
        if not name or not name.strip():
            raise InvalidContentError("Group name cannot be empty")

        name = name.strip()
        if len(name) > 100:
            raise InvalidContentError("Group name cannot exceed 100 characters")

        # Validate content
        content_result = self._content_filter_svc.validate_content(name)
        if not content_result.valid:
            raise InvalidContentError("Invalid group name", content_result.issues)

        max_parts = (
            max_participants
            if max_participants is not None
            else self._get_config("max_group_participants", 100)
        )

        # Build participant list
        participants = list(set([owner_id] + (participant_ids or [])))
        if max_parts < 1:
            raise ParticipantLimitError(
                "Group must allow at least 1 participant", max_parts, len(participants)
            )
        if len(participants) > max_parts:
            raise ParticipantLimitError(
                f"Cannot create group with more than {max_parts} participants",
                max_parts,
                len(participants),
            )

        # Batch validate all participants exist
        existence = self._user_settings_svc.users_exist_batch(participants)
        for uid, exists in existence.items():
            if not exists:
                raise InvalidRecipientError(f"User {uid} does not exist")

        # Enforce the same DM privacy rules create_dm applies before any row is
        # written; group sends are outside the DM-only send gate. Checking only
        # owner<->participant admits two supplied participants who block each
        # other (or whose DM settings exclude one another) even though
        # add_participant rejects the same pair after creation. Mirror that
        # gate across every pair of non-owner participants.
        non_owner = [uid for uid in participants if uid != owner_id]
        for uid in non_owner:
            self.enforce_group_dm_privacy(owner_id, uid)
        for i, first in enumerate(non_owner):
            for second in non_owner[i + 1 :]:
                self.enforce_group_dm_privacy(first, second)
                self.enforce_group_dm_privacy(second, first)

        now = self._get_timestamp()
        conv_id = self._generate_id()
        encrypted = get_encrypt_messages_default()

        # SECURITY: the conversation header and its participant rows are ONE
        # logical creation. SQLite runs with isolation_level=None (every
        # execute() autocommits), so back-to-back autocommit writes could leave
        # a half-created group when a later participant INSERT failed: the
        # conversation (and earlier members) stayed live while the caller was
        # told creation failed. Hold the header write and every participant
        # write in ONE transaction and roll the whole group back on any
        # failure. Fall back to legacy autocommit only for DB doubles/drivers
        # without transaction control.
        supports_txn = all(
            hasattr(self._db, method)
            for method in ("begin_transaction", "commit", "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._repo.create(
                conv_id,
                ConversationType.GROUP,
                now,
                name=content_result.sanitized_content,
                owner_id=owner_id,
                max_participants=max_parts,
                encrypted=encrypted,
            )

            # Add participants
            for uid in participants:
                role = (
                    ParticipantRole.OWNER if uid == owner_id else ParticipantRole.MEMBER
                )
                self._participant_svc.add_participant(conv_id, uid, role)
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise

        logger.debug(
            f"Created group conversation {conv_id} with {len(participants)} participants"
        )

        conv = self.get_conversation(conv_id, owner_id)
        if conv is None:
            raise ConversationNotFoundError(
                f"Failed to retrieve created conversation {conv_id}"
            )
        return conv

    def get_or_create_notes(self, user_id: SnowflakeID) -> Conversation:
        """Get or create a personal notes conversation for a user."""
        # Check if notes conversation already exists
        existing = self._repo.get_notes_conversation(user_id)
        if existing:
            conv = self.get_conversation(existing["id"], user_id)
            if conv:
                return conv

        # Create new notes conversation
        now = self._get_timestamp()
        conv_id = self._generate_id()
        encrypted = get_encrypt_messages_default()

        self._repo.create(
            conv_id,
            ConversationType.NOTES,
            now,
            name="Personal Notes",
            max_participants=1,
            encrypted=encrypted,
        )

        # Add user as sole participant
        self._participant_svc.add_participant(conv_id, user_id, ParticipantRole.OWNER)

        logger.debug(f"Created notes conversation {conv_id} for user {user_id}")

        conv = self.get_conversation(conv_id, user_id)
        if conv is None:
            raise ConversationNotFoundError(
                f"Failed to retrieve created notes conversation {conv_id}"
            )
        return conv

    def create_server_channel_conversation(
        self, server_id: SnowflakeID, channel_id: SnowflakeID
    ) -> Conversation:
        """Create a conversation for a server channel."""
        now = self._get_timestamp()
        conv_id = self._generate_id()
        encrypted = get_encrypt_messages_default()
        metadata = {"server_id": server_id, "channel_id": channel_id}

        self._repo.create(
            conv_id,
            ConversationType.GROUP,
            now,
            encrypted=encrypted,
            metadata=metadata,
        )

        logger.debug(
            f"Created server channel conversation {conv_id} for channel {channel_id}"
        )

        return Conversation(
            id=conv_id,
            conversation_type=ConversationType.GROUP,
            created_at=now,
            updated_at=now,
            encrypted=encrypted,
            metadata=metadata,
        )

    def create_thread_conversation(
        self, server_id: SnowflakeID, channel_id: SnowflakeID, name: str
    ) -> Conversation:
        """Create a conversation for a thread."""
        now = self._get_timestamp()
        conv_id = self._generate_id()
        encrypted = get_encrypt_messages_default()
        metadata = {"server_id": server_id, "channel_id": channel_id}

        self._repo.create(
            conv_id,
            ConversationType.THREAD,
            now,
            name=name,
            encrypted=encrypted,
            metadata=metadata,
        )

        logger.debug(f"Created thread conversation {conv_id} for thread '{name}'")

        return Conversation(
            id=conv_id,
            conversation_type=ConversationType.THREAD,
            name=name,
            created_at=now,
            updated_at=now,
            encrypted=encrypted,
            metadata=metadata,
        )

    def get_conversation(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Conversation]:
        """Get a conversation by ID if user has access."""
        if not self._participant_svc.is_participant(conversation_id, user_id):
            return None

        row = self._repo.get_by_id(conversation_id)
        if not row:
            return None

        return self._repo.row_to_model(row)

    def conversation_exists(self, conversation_id: SnowflakeID) -> bool:
        """Membership-agnostic existence probe (mirrors servers channel_exists)."""
        return self._repo.get_by_id(conversation_id) is not None

    def get_conversations(
        self,
        user_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        conversation_type: Optional[ConversationType] = None,
    ) -> List[Conversation]:
        """Get user's conversations with pagination."""
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole list.
        limit = max(0, min(limit, 100))

        rows = self._repo.get_user_conversations(
            user_id, limit, before_id, conversation_type
        )
        return [self._repo.row_to_model(row) for row in rows]

    def update_conversation(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        name: Optional[str] = None,
        max_participants: Optional[int] = None,
    ) -> Conversation:
        """Update conversation settings."""
        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        if conv_type == ConversationType.DM.value:
            raise ConversationTypeError("Cannot update DM settings")

        # Check permission
        self._participant_svc.require_permission(
            conversation_id,
            user_id,
            [ParticipantRole.OWNER, ParticipantRole.ADMIN],
            "Only owner or admin can update conversation",
        )

        validated_name = None
        if name is not None:
            name = name.strip()
            if not name:
                raise InvalidContentError("Group name cannot be empty")
            content_result = self._content_filter_svc.validate_content(name)
            if not content_result.valid:
                raise InvalidContentError("Invalid group name", content_result.issues)
            validated_name = content_result.sanitized_content

        if max_participants is not None and max_participants < conv.participant_count:
            raise ParticipantLimitError(
                "Cannot set max below current participant count",
                max_participants,
                conv.participant_count,
            )

        now = self._get_timestamp()
        self._repo.update(
            conversation_id,
            now,
            name=validated_name,
            max_participants=max_participants,
        )

        # Invalidate cache
        invalidate_pattern(f"conv_data:*int:{conversation_id}:*")

        conv = self.get_conversation(conversation_id, user_id)
        if conv is None:
            raise ConversationNotFoundError(
                f"Failed to retrieve updated conversation {conversation_id}"
            )
        return conv

    def delete_conversation(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> bool:
        """Delete a conversation (soft delete)."""
        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        # For groups, only owner can delete. ``owner_id`` is copied verbatim
        # from the authoritative conversation row, so require a genuine int
        # owner id: a coerced value (float 7.0 or bool True) would otherwise
        # compare equal to a different caller's id and let a mere member
        # delete somebody else's group. Fail closed on malformed rows.
        if conv_type == ConversationType.GROUP.value:
            owner_id = conv.owner_id
            if type(owner_id) is not int or owner_id != int(user_id):
                raise ConversationAccessDeniedError("Only owner can delete group")

        now = self._get_timestamp()
        if conv_type == ConversationType.GROUP.value:
            # ``conv.owner_id`` came from the get_conversation() read above.
            # Ownership can transfer in the check->write gap (a leaving owner
            # promoting a successor, or another privileged path), so bind the
            # soft delete to the authoritative owner predicate and fail closed
            # when the guarded UPDATE matches no row.
            changed = self._repo.soft_delete_if_owner(conversation_id, now, user_id)
            if changed == 0:
                raise ConversationAccessDeniedError(
                    "Conversation ownership changed concurrently; refusing to delete"
                )
        else:
            self._repo.soft_delete(conversation_id, now)

        # Invalidate cache
        invalidate_pattern(f"conv_data:*int:{conversation_id}:*")

        # For DMs, also remove the lookup entry
        if conv_type == ConversationType.DM.value:
            # M14 (stale-cache): resolve the TRUE participant pair for the
            # DM-lookup cache key BEFORE deleting. The previous code keyed
            # invalidation off (user_id, conv.owner_id), but DMs are created
            # with owner_id=NULL, so it invalidated the phantom key
            # dm_lookup:<user>:<user> -- never the real dm_lookup:<u1>:<u2>
            # entry -- leaving a stale pair->conversation mapping behind that
            # DM-channel resolution / list-DMs kept reading post-transfer and
            # resolving to the deleted conversation.
            try:
                _dm_user_ids = list(
                    self._participant_svc.get_participant_ids(conversation_id)
                )
            except Exception:
                _dm_user_ids = []
            if len(_dm_user_ids) >= 2:
                _dm_a, _dm_b = _dm_user_ids[0], _dm_user_ids[1]
            elif len(_dm_user_ids) == 1:
                _dm_a, _dm_b = user_id, _dm_user_ids[0]
            else:
                _dm_a, _dm_b = user_id, (conv.owner_id or user_id)
            self._repo.delete_dm_lookup(conversation_id)
            # Invalidate BOTH participant mappings, in EITHER user-pair
            # ordering (writers key the canonical min:max form, but a
            # reversed key must never survive either), plus per-user
            # wildcards so any other DM-lookup key mentioning either
            # participant is evicted and re-reads fresh from the DB.
            # NOTE: no local import here — ``invalidate_pattern`` is already
            # imported at module level; a local import would shadow it for the
            # whole function and raise UnboundLocalError above.
            invalidate_pattern(f"dm_lookup:{_dm_a}:{_dm_b}")
            invalidate_pattern(f"dm_lookup:{_dm_b}:{_dm_a}")
            invalidate_pattern(f"dm_lookup:*{_dm_a}*")
            invalidate_pattern(f"dm_lookup:*{_dm_b}*")

        logger.debug(f"Deleted conversation {conversation_id}")
        return True

    def leave_conversation(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> bool:
        """Leave a conversation."""
        conv = self.get_conversation(conversation_id, user_id)
        if not conv:
            raise ConversationNotFoundError("Conversation not found")

        conv_type = getattr(conv, "conversation_type", None)
        if isinstance(conv_type, str):
            conv_type = conv_type.lower()
        else:
            conv_type = getattr(conv_type, "value", conv_type)

        if conv_type == ConversationType.DM.value:
            return self.delete_conversation(user_id, conversation_id)

        participant = self._participant_svc.get_participant(conversation_id, user_id)
        if not participant:
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        # If owner is leaving, transfer ownership or delete
        if participant.role == ParticipantRole.OWNER:
            new_owner = self._participant_svc.find_next_owner(conversation_id, user_id)

            if new_owner:
                self._participant_svc.update_role(
                    conversation_id, new_owner, ParticipantRole.OWNER
                )
                self._repo.update_owner(conversation_id, new_owner)
                # M14: the per-user conversation cache (conv_data:<user>:<id>)
                # captures the resolved owner; promoting a new owner without
                # invalidating it left the NEW owner (and other participants)
                # reading the stale previous owner until TTL expiry.
                invalidate_pattern(f"conv_data:*int:{conversation_id}:*")
            else:
                return self.delete_conversation(user_id, conversation_id)

        # Remove participant
        self._participant_svc.remove_participant(conversation_id, user_id)

        # If this was the last participant, delete the conversation. Only the
        # emptiness of the roster matters, so ask for a scalar COUNT instead of
        # materializing every remaining participant user id (which scaled with
        # group size for a boolean verdict).
        if self._participant_svc._repo.count_by_conversation(conversation_id) == 0:
            return self.delete_conversation(user_id, conversation_id)

        return True

    def update_last_message(
        self,
        conversation_id: SnowflakeID,
        message_id: SnowflakeID,
        message_at: int,
        auto_commit: bool = True,
    ) -> None:
        """Update conversation's last message info."""
        self._repo.update(
            conversation_id,
            message_at,
            last_message_id=message_id,
            last_message_at=message_at,
            auto_commit=auto_commit,
        )
