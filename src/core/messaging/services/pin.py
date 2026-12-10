"""
Pin service - Business logic for pinned messages.
"""

from typing import Any, Dict, List, Optional

import utils.logger as logger

from ..models import Message
from ..repositories.pin import PinRepository, MAX_PIN_FETCH
from ..repositories.message import MessageRepository
from ..exceptions import (
    ConversationAccessDeniedError,
    MessageNotFoundError,
    PinLimitError,
    MessageNotPinnedError,
)
from .base import BaseService
from .participant import ParticipantService
from src.core.base import SnowflakeID
from src.core.database.cache.operations import cache_delete, invalidate_pattern


# The HTTP pins listing is served by ``@cached(ttl=120,
# prefix="channel_pins_api", key_builder=authenticated_cache_key(...))`` in
# ``src/api/routes/messages/messages_list.py``. That entry lives in the SHARED
# Valkey tier (plus each worker's short L1), is keyed per credential and
# channel, and caches the whole pinned-message page for two minutes. A
# pin/unpin is a channel-wide mutation: every viewer's page changes. Without
# an eviction from this single mutation funnel every worker keeps serving the
# pre-mutation list for the full TTL -- including the worker that handled the
# write. Clear the namespace (the channel id is not reconstructable here and
# callers may address the channel by its conversation alias, so a narrower glob
# could miss entries); pin mutations are rare compared with pin reads.
_PINNED_LIST_CACHE_PATTERN = "channel_pins_api:*"


def _invalidate_pinned_list_cache() -> None:
    """Evict shared pinned-message listings after a committed pin/unpin.

    Best effort: the mutation has already committed, so a cache outage must
    never turn it into an error; the short TTL remains the backstop.
    """
    try:
        invalidate_pattern(_PINNED_LIST_CACHE_PATTERN)
    except Exception as exc:  # pragma: no cover - invalidation is not critical
        logger.debug(f"pinned-message list invalidation failed: {exc}")


def _server_authoritative_actor(fallback: Any) -> Any:
    """Return the identity the server authenticated for this request.

    PinService is reachable from the module-level ``messaging.pin_message`` /
    ``unpin_message`` helpers, so its ``user_id`` argument is caller-controlled.
    A forged value would attribute a pin/unpin of another member's message to
    the wrong actor in the permanent audit trail. Prefer the identity the auth
    middleware bound to this request; keep the explicit value only for
    non-request callers (workers, internal calls and test doubles).
    """
    try:
        from src.core.admin.logging import (
            _server_authoritative_actor as _resolve_actor,
        )

        return _resolve_actor(fallback)
    except Exception:  # pragma: no cover - core import-cycle guard
        pass
    try:
        from src.api.middleware.request_context import current_context

        ctx = current_context()
        if ctx is None:
            return fallback
        user = getattr(ctx, "user", None)
        if user is None:
            return fallback
        user_id = getattr(user, "user_id", None)
        if user_id is None or isinstance(user_id, bool):
            return fallback
        actor = int(user_id)
    except Exception:  # pragma: no cover - unwired dependency
        return fallback
    return actor if actor > 0 else fallback


def _audit_pin_action(
    action: str,
    actor_id: Any,
    message_id: SnowflakeID,
    conversation_id: SnowflakeID,
    author_id: Any,
) -> None:
    """Append tamper-evident evidence of a completed pin/unpin.

    Pinning or unpinning another member's message mutates the visible state of
    content the actor does not own. The pin row stores ``pinned_by``, but a
    writer with database access can rewrite that row; the shared append-only,
    HMAC-chained audit store gives tamper-evident proof of who performed the
    mutation, on which message and in which conversation. The actor and all
    metadata come from the server-authenticated request and the authoritative
    message row, never from a caller-supplied value.

    A failed append is reported as a bounded, secret-safe warning but never
    turns a successful pin/unpin into a failed one.
    """
    try:
        from src.core.telemetry.audit import AuditChain

        AuditChain().append(
            action=action,
            actor_id=actor_id,
            target_type="message",
            target_id=message_id,
            details={
                "conversation_id": conversation_id,
                "author_id": author_id,
            },
        )
    except Exception as exc:
        from src.core.security.audit import safe_log_line

        logger.warning(safe_log_line("messaging.pin.audit_failed", exc))


def _get_servers_module():
    """Return the servers module without importing the whole API app.

    Mirrors the lazy-resolution strategy in services/message/edit_delete.py
    and services/forwarding.py: prefer the already-configured ``src.api``
    provider, fall back to the light ``src.core.servers`` import.
    """
    import sys

    api_mod = sys.modules.get("src.api")
    if api_mod is not None:
        get_servers = getattr(api_mod, "get_servers", None)
        if get_servers is not None:
            try:
                servers = get_servers()
                if servers:
                    return servers
            except Exception as lookup_error:
                logger.debug(f"servers module lookup failed: {lookup_error}")
    try:
        from src.core import servers

        return servers
    except ImportError:
        return None


def _can_view_conversation_messages(user_id, conversation_id) -> bool:
    """Fail closed when a conversation is backed by a channel the caller can't view.

    ``ParticipantService.is_participant`` grants every member of a server
    participation in its channel conversations, independent of the per-channel
    ``channels.view`` permission. Pin/unpin mutate message state and drive pin
    broadcasts/pin listings, so a member denied view on a private channel must
    not be able to pin or unpin its messages by addressing the backing
    conversation id directly at the *service* layer (which bypasses the route's
    channel-view gate). Resolve the backing channel membership-agnostically and
    require a live view grant on it. A conversation with no backing channel is a
    genuine DM/group and stays gated by participation alone.
    """
    servers = _get_servers_module()
    if servers is None:
        # The backing-channel lookup cannot be evaluated without the servers
        # module. Deny instead of skipping the gate: an unwired dependency is
        # exactly the state in which the reverse lookup cannot prove the
        # absence of a private-channel alias (the unwired-dependency invariant
        # in src/tests/api/test_unwired_dependency_fails_closed.py).
        return False
    reverse = getattr(servers, "get_channel_by_conversation", None)
    if not callable(reverse):
        return True  # legacy/stub store: only the participation gate is available
    try:
        info = reverse(int(conversation_id))
    except Exception:
        return False  # unproven alias must never grant access
    if info is None:
        return True  # DM/group conversation
    if isinstance(info, dict):
        channel_id = info.get("id")
    else:
        channel_id = getattr(info, "id", None)
    if channel_id is None:
        return False
    # Reuse the srv_channels row the reverse lookup already loaded. The
    # row-accepting gate makes the same live membership + channels.view
    # decision as get_channel(channel_id, user_id) without a second
    # ``SELECT * FROM srv_channels`` of the identical row. Stub servers
    # modules that predate the row gate keep the authoritative get_channel
    # path, so no access is loosened.
    visible = None
    row_gate = getattr(servers, "channel_row_visible", None)
    if callable(row_gate):
        try:
            visible = bool(row_gate(info, int(user_id)))
        except Exception:
            visible = None
    if visible is None:
        get_channel = getattr(servers, "get_channel", None)
        if not callable(get_channel):
            return False
        try:
            visible = get_channel(int(channel_id), int(user_id)) is not None
        except Exception:
            return False
    return visible


class PinService(BaseService):
    """Service for pin operations."""

    def __init__(
        self,
        db: Any,
        participant_service: ParticipantService,
    ) -> None:
        super().__init__(db)
        self._repo = PinRepository(db)
        self._message_repo = MessageRepository(db)
        self._participant_svc = participant_service

    def pin_message(self, user_id: SnowflakeID, message_id: SnowflakeID) -> bool:
        """Pin a message in its conversation."""
        msg_row = self._message_repo.get_by_id(message_id)
        if not msg_row:
            raise MessageNotFoundError("Message not found")

        if msg_row["deleted"]:
            raise MessageNotFoundError("Message not found")

        conversation_id = msg_row["conversation_id"]

        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        # Participation alone grants every server member access to its channel
        # conversations, independent of the per-channel channels.view grant.
        # Pin/unpin mutate message state and drive pin broadcasts/listings, so
        # enforce the backing-channel view gate here as well: service callers
        # (messaging.pin_message / unpin_message) bypass the route's live gate.
        # Use the authoritative conversation id from the stored message row,
        # never a caller-supplied id, and fail closed.
        if not _can_view_conversation_messages(user_id, conversation_id):
            raise ConversationAccessDeniedError(
                "Cannot view messages in this conversation"
            )

        # Check if already pinned
        if self._repo.exists(message_id):
            return True

        # Check pin limit
        max_pins = self._get_config("max_pinned_messages", 50)
        pin_count = self._repo.count_by_conversation(conversation_id)

        if pin_count >= max_pins:
            raise PinLimitError(
                f"Cannot pin more than {max_pins} messages",
                max_pins,
                pin_count,
            )

        now = self._get_timestamp()
        pin_id = self._generate_id()

        self._repo.create(pin_id, conversation_id, message_id, user_id, now)

        # Pinning another member's message is a privileged mutation of content
        # the actor does not own. Record it in the append-only, HMAC-chained
        # audit store with the server-authenticated actor -- not the
        # caller-supplied ``user_id`` -- plus server-derived message metadata.
        _audit_pin_action(
            "message.pin",
            _server_authoritative_actor(user_id),
            message_id,
            conversation_id,
            msg_row.get("author_id"),
        )

        # The message object cache (msg:obj:{id}) stores the hydrated
        # Message with its pin state; stale entries made the post-pin
        # broadcast carry pinned=false for up to an hour (same contract as
        # the edit/delete paths, which delete before re-hydrating).
        cache_delete(f"msg:obj:{message_id}")
        # The shared HTTP pins page is now stale for every credential and
        # worker; evict it so a refetch after CHANNEL_PINS_UPDATE sees the pin.
        _invalidate_pinned_list_cache()

        return True

    def unpin_message(self, user_id: SnowflakeID, message_id: SnowflakeID) -> bool:
        """Unpin a message."""
        msg_row = self._message_repo.get_by_id(message_id)
        if not msg_row:
            raise MessageNotFoundError("Message not found")

        if not self._participant_svc.is_participant(
            msg_row["conversation_id"], user_id
        ):
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        # Mirror pin_message: the authoritative message row's conversation id
        # must also resolve to a channel the caller can view. Service callers
        # bypass the route gate, so this is the authoritative denial point.
        if not _can_view_conversation_messages(user_id, msg_row["conversation_id"]):
            raise ConversationAccessDeniedError(
                "Cannot view messages in this conversation"
            )

        if not self._repo.exists(message_id):
            raise MessageNotPinnedError("Message is not pinned")

        self._repo.delete(message_id)

        # Mirror the pin path: unpinning somebody else's message must also be
        # attributable in the tamper-evident audit trail.
        _audit_pin_action(
            "message.unpin",
            _server_authoritative_actor(user_id),
            message_id,
            msg_row["conversation_id"],
            msg_row.get("author_id"),
        )

        # Mirror the pin path: drop the stale cached message object so the
        # unpin broadcast reports pinned=false immediately.
        cache_delete(f"msg:obj:{message_id}")
        # Mirror the pin path: the shared pins page still lists the message
        # until its TTL unless this mutation evicts it on every worker.
        _invalidate_pinned_list_cache()

        return True

    def get_pinned_messages(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        limit: int = MAX_PIN_FETCH,
    ) -> List[Message]:
        """Get the most recently pinned messages in a conversation (bounded)."""
        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise ConversationAccessDeniedError(
                "Not a participant in this conversation"
            )

        # A pin listing returns full message content, so it needs the same
        # live backing-channel view grant as a message read. Participation in
        # a server channel is not a channels.view grant; service callers that
        # bypass the route must be denied here as well.
        if not _can_view_conversation_messages(user_id, conversation_id):
            raise ConversationAccessDeniedError(
                "Cannot view messages in this conversation"
            )

        rows = self._repo.get_pinned_messages(conversation_id, limit)

        messages = []
        for row in rows:
            pin_info = {"pinned_by": row["pinned_by"], "pinned_at": row["pinned_at"]}
            msg = self._message_repo.row_to_model(row, pin_info)
            messages.append(msg)

        return messages

    def is_pinned(self, message_id: SnowflakeID) -> bool:
        """Check if a message is pinned."""
        return self._repo.exists(message_id)

    def get_pin_info(self, message_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get pin info for a message."""
        return self._repo.get_by_message(message_id)

    def get_batch_pin_info(
        self, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, Dict[str, Any]]:
        """Get pin info for multiple messages (batch operation)."""
        return self._repo.get_batch_by_messages(message_ids)
