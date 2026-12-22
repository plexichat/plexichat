"""
Edit and delete message operations mixin for the MessageService.
"""

from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.database import cache_set, cache_delete, get_valkey_client as get_client
from src.utils.encryption import (
    encrypt_message,
    blind_index,
)

from ...models import Message, ParticipantRole
from ...exceptions import (
    MessageNotFoundError,
    MessageAccessDeniedError,
    InvalidContentError,
    MessageConflictError,
    MessageEditWindowExpiredError,
)
from ..base import BaseService, effective_user_limit, get_encrypt_messages_default
from .. import unread_cache
from .protocol import MessageServiceProtocol
from .search_helpers import search_index_message, search_remove_from_index


def _invalidate_unread_after_delete() -> None:
    """Drop the bounded unread aggregate after a delete changes unread counts.

    The unread COUNT excludes ``deleted = 1`` rows, so a soft/hard delete
    lowers the badge for every participant except the author. Like the send
    path (which invalidates the same namespace on message creation), the
    author list is not resolved here, so the whole namespace is dropped and
    the next read recomputes from rows. Best effort: the short cache TTL is a
    safety net, and a cache failure must never undo a committed delete.
    """
    try:
        unread_cache.invalidate_all()
    except Exception as e:
        logger.debug(f"Failed to invalidate unread aggregate cache on delete: {e}")


def _invalidate_pinned_list_after_delete() -> None:
    """Evict the cached HTTP pins page after a delete removes pinned content.

    ``GET /channels/{channel_id}/pins`` is served by ``@cached(ttl=120,
    prefix="channel_pins_api", ...)`` in the HTTP layer. A soft delete keeps a
    tombstone row, but the listing filters deleted messages, so the cached
    page is stale the moment the delete commits -- and it still carried the
    deleted message's pre-delete content and ``deleted=false`` flag. Pin/unpin
    already evict the same namespace from ``PinService``; delete is the other
    mutation funnel for that page. Best effort: the TTL is the backstop and a
    cache failure must never undo a committed delete.
    """
    try:
        from ..pin import _invalidate_pinned_list_cache

        _invalidate_pinned_list_cache()
    except Exception as e:
        logger.debug(f"Failed to invalidate pinned list cache on delete: {e}")


# A single bulk request must never be able to grow without bound. Both the
# delete and archive paths draw from the same cap so one cannot silently
# drift past the other (the archive path previously had no cap at all).
BULK_OPERATION_MAX_IDS = 100
BULK_DELETE_MAX_IDS = BULK_OPERATION_MAX_IDS
BULK_ARCHIVE_MAX_IDS = BULK_OPERATION_MAX_IDS


def _get_servers_module():
    """Return the servers module without importing the whole API app.

    Mirrors the lazy-resolution strategy in services/message_status.py:
    prefer the already-configured ``src.api`` provider, fall back to the
    light ``src.core.servers`` import.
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
                # The servers module may not be initialised yet; fall through to
                # the direct import below.
                logger.debug(f"servers module lookup failed: {lookup_error}")
    try:
        from src.core import servers

        return servers
    except ImportError:
        return None


def _resolve_channel_conversation_scope(channel_id) -> set:
    """Resolve a URL channel id to the set of conversation ids it may map to.

    A channel id in this codebase is either a conversation id itself
    (DM/group conversations) or a server channel id whose messages live in
    the linked ``conversation_id``. Returns both candidates so callers can
    scope operations to the requested channel.
    """
    scope = {int(channel_id)}
    servers = _get_servers_module()
    if servers is None:
        return scope
    getter = getattr(servers, "get_channel_conversation_id", None)
    if getter is None:
        return scope
    try:
        linked = getter(int(channel_id))
        if linked:
            scope.add(int(linked))
    except Exception as e:
        logger.debug(f"Failed to resolve conversation for channel {channel_id}: {e}")
    return scope


def _is_server_message_moderator(user_id, conversation_id) -> bool:
    """True when user holds server ``messages.manage`` on the channel that
    backs ``conversation_id`` (server-channel moderator path).
    """
    servers = _get_servers_module()
    if servers is None:
        return False
    lookup = getattr(servers, "get_channel_by_conversation", None)
    if lookup is None:
        return False
    try:
        info = lookup(int(conversation_id))
    except Exception as e:
        logger.debug(
            f"Failed to resolve server channel for conversation {conversation_id}: {e}"
        )
        return False
    if not info:
        return False
    has_permission = getattr(servers, "has_permission", None)
    if has_permission is None:
        return False
    try:
        return bool(
            has_permission(
                int(user_id),
                int(info["server_id"]),
                "messages.manage",
                int(info["id"]),
            )
        )
    except Exception as e:
        logger.debug(f"Server moderator permission check failed: {e}")
        return False


def _can_view_conversation_messages(user_id, conversation_id) -> bool:
    """Fail closed when a conversation is backed by a channel the caller can't view.

    Message routes accept the conversation id backing a server channel as an
    alias for that channel. A live view gate keyed only on the URL id misses
    that alias: ``channel_exists``/``get_channel`` report "not a channel" for
    the conversation id, so a member denied ``channels.view`` on a private
    channel could still bulk-delete its messages -- including other users'
    messages when they hold the OWNER role seeded on channel creation. Resolve
    the backing channel membership-agnostically and require a live view grant
    on it. A conversation with no backing channel is a genuine DM/group and
    stays gated by participation alone.
    """
    servers = _get_servers_module()
    if servers is None:
        # The backing-channel lookup cannot be evaluated without the servers
        # module. Deny instead of skipping the gate: an unwired dependency is
        # exactly the state in which the reverse lookup cannot prove the
        # absence of a private-channel alias (the unwired-dependency invariant
        # in src/tests/api/test_unwired_dependency_fails_closed.py).
        return False
    # A server store that has not been initialised cannot back ANY
    # conversation with a channel, so there is no channel alias to gate.
    # Real aliases (an initialised store that cannot prove the view) still
    # fail closed below; an uninitialised store has no channel table from
    # which an alias could be produced in the first place.
    if getattr(servers, "_setup_complete", True) is False:
        return True
    reverse = getattr(servers, "get_channel_by_conversation", None)
    if not callable(reverse):
        return True  # legacy/stub store: only the URL-id gate can be checked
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


def _resolve_authoritative_server_scope(conversation_id) -> Optional[tuple]:
    """Resolve ``(channel_id, server_id)`` from a message's SERVER conversation.

    The edit route derives its moderation/timeout ``server_id`` from the
    client-supplied URL id. That id may be the conversation-id alias of a
    server channel, which ``get_channel`` cannot see as a channel, so the
    server-scoped gates silently do not run for that spelling. Derive the
    scope here from the message's authoritative conversation id instead: it
    cannot be spoofed by the caller and also protects service-level callers
    (websocket handlers, background tasks) that never pass through the route
    gate at all. ``None`` means the conversation has no backing server channel
    (a genuine DM/group) and carries no server timeout to enforce.
    """
    servers = _get_servers_module()
    if servers is None:
        return None
    lookup = getattr(servers, "get_channel_by_conversation", None)
    if not callable(lookup):
        return None
    try:
        info = lookup(int(conversation_id))
    except Exception:
        return None
    if not info:
        return None
    if isinstance(info, dict):
        channel_id = info.get("id")
        server_id = info.get("server_id")
    else:
        channel_id = getattr(info, "id", None)
        server_id = getattr(info, "server_id", None)
    if channel_id is None or server_id is None:
        return None
    try:
        return int(channel_id), int(server_id)
    except (TypeError, ValueError):
        return None


def _is_genuine_author(author_id: Any, user_id: SnowflakeID) -> bool:
    """Only a genuine ``int`` author id from the authoritative row proves authorship.

    Delete authorization used a loose ``msg_row["author_id"] == user_id``
    comparison. A malformed-but-coercible value in the column (a float id such
    as ``100.0``, or ``True``) compares equal to a non-author's integer id and
    promotes them to author, letting them delete or hard-delete someone else's
    message. Require a genuine integer from the row and fail closed otherwise.
    ``type()`` (not ``isinstance``) also rejects ``bool``, an ``int`` subclass.
    """
    if type(author_id) is not int:
        return False
    return author_id == int(user_id)


class EditDeleteMixin(BaseService, MessageServiceProtocol):
    @staticmethod
    def _cleanup_thread_links(message_id) -> None:
        """Best-effort unlink of a deleted message from any threads.

        When the threads module is wired, every ``thread_messages`` link
        referencing this message is dropped, affected thread counters are
        re-synced and starter linkage is cleared. Failures never block
        the delete itself.
        """
        try:
            from src.core import threads as threads_mod

            threads_mod.unlink_deleted_message(int(message_id))
        except Exception as e:
            logger.debug(f"Thread link cleanup skipped for {message_id}: {e}")

    """Mixin providing edit and delete operations."""

    _ratchet_manager: Any = None

    def _can_edit_outside_window(self, user_id, conversation_id) -> bool:
        """Moderator exemption from the edit-window restriction.

        Conversation OWNER/ADMIN participants and server users holding
        ``messages.manage`` on the backing channel may edit regardless of
        the configured ``messaging.edit_window_seconds`` window.
        """
        try:
            participant = self._participant_svc.get_participant(
                conversation_id, user_id
            )
            if participant and participant.role in [
                ParticipantRole.OWNER,
                ParticipantRole.ADMIN,
            ]:
                return True
        except Exception as e:
            logger.debug(f"Edit-window participant check failed: {e}")
        return _is_server_message_moderator(user_id, conversation_id)

    def edit_message(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        content: str,
        expected_edited_at: Optional[int] = None,
    ) -> Message:
        """Edit a message (own messages only).

        ``expected_edited_at`` is an optional optimistic-concurrency token:
        when provided it must match the message's current revision
        (``edited_at``, falling back to ``updated_at`` for never-edited
        messages) or a :class:`MessageConflictError` is raised. Clients
        that ignore the field keep full backward compatibility (the token
        is simply not enforced).
        """
        msg_row = self._repo.get_by_id(message_id)
        if not msg_row or msg_row["deleted"]:
            raise MessageNotFoundError("Message not found")

        if not self._participant_svc.is_participant(
            msg_row["conversation_id"], user_id
        ):
            raise MessageNotFoundError("Message not found")

        # Participation is granted to every member of a server, independent of
        # the per-channel ``channels.view`` grant. The edit route gates the URL
        # channel id, but message routes also accept the backing conversation
        # id as an alias, and internal/service callers bypass the route gate
        # entirely. Re-check the live view grant on the channel backing this
        # message's conversation so a view-denied member cannot edit through
        # the alias. Reuse the same fail-closed helper as bulk delete.
        if not _can_view_conversation_messages(user_id, msg_row["conversation_id"]):
            raise MessageNotFoundError("Message not found")

        if msg_row["author_id"] != user_id:
            raise MessageAccessDeniedError("Can only edit own messages")

        # Authoritative server scope: derive the backing channel/server from
        # the message's SERVER-SIDE conversation id, never from the
        # client-supplied URL alias. The route's ``get_channel(url_id)`` probe
        # cannot see a conversation-id alias as a channel, so its timeout (and
        # automod) gates silently skip that spelling -- a timed-out member can
        # otherwise keep editing their messages through the alias. Enforce the
        # timeout here on the authoritative scope (failing closed when the
        # check itself is unproven) and cover internal callers that bypass the
        # route entirely. A DM/group has no backing channel and is not gated.
        authoritative_scope = _resolve_authoritative_server_scope(
            msg_row["conversation_id"]
        )
        if authoritative_scope is not None:
            _, authoritative_server_id = authoritative_scope
            servers = _get_servers_module()
            timeout_checker = getattr(servers, "is_timed_out", None)
            if callable(timeout_checker):
                try:
                    timed_out = bool(timeout_checker(user_id, authoritative_server_id))
                except Exception:
                    timed_out = True  # unproven -> fail closed
                if timed_out:
                    raise MessageAccessDeniedError(
                        "Cannot edit while timed out in this server"
                    )

        # Optimistic locking (M3): reject stale writes when the client
        # supplied a revision token that no longer matches.
        if expected_edited_at is not None:
            current_revision = msg_row.get("edited_at") or msg_row.get("updated_at")
            if current_revision is None or int(expected_edited_at) != int(
                current_revision
            ):
                raise MessageConflictError(
                    "Message was modified by another request; refresh and retry",
                    expected=expected_edited_at,
                    actual=current_revision,
                )

        # Configurable edit window (parity #1): 0 (the default) means no
        # limit; a positive value restricts edits to that many seconds
        # after creation, except for moderators/admins.
        edit_window_seconds = int(self._get_config("edit_window_seconds", 0) or 0)
        if edit_window_seconds > 0:
            now_check = self._get_timestamp()
            created_at = int(msg_row.get("created_at") or 0)
            if (
                created_at > 0
                and now_check - created_at > edit_window_seconds * 1000
                and not self._can_edit_outside_window(
                    user_id, msg_row["conversation_id"]
                )
            ):
                raise MessageEditWindowExpiredError(
                    "Edit window has expired for this message"
                )

        user_settings = self._user_settings_svc.get_message_settings(user_id)
        # Override semantics: the per-user value may tighten the configured
        # ceiling but never raise it.
        max_length = effective_user_limit(
            user_settings.max_message_length,
            self._get_config("max_message_length", 4000),
        )
        user_filter = self._content_filter_svc.get_filter_settings(user_id)

        content_result = self._content_filter_svc.validate_content(
            content, user_filter, max_length
        )
        if not content_result.valid:
            raise InvalidContentError("Invalid message content", content_result.issues)

        now = self._get_timestamp()
        final_content = content_result.sanitized_content
        content_idx = blind_index(final_content, "message_content")

        # No-op detection MUST happen on plaintext: AES-GCM uses a random
        # nonce per encryption, so resubmitting identical text yields a
        # different ciphertext and would falsely register as an edit (raising
        # ``edited`` and rotating the cipher). The deterministic blind index
        # of the sanitized plaintext is compared instead — it is stored for
        # every message by both the send path (send.py) and this edit path,
        # so identical content is detected regardless of encryption mode.
        existing_index = msg_row.get("content_index") if msg_row else None
        if existing_index is not None and str(existing_index) == content_idx:
            msg = self.get_message(user_id, message_id)
            if msg is None:
                raise MessageNotFoundError("Failed to retrieve message")
            return msg

        if self._get_config("encrypt_messages", get_encrypt_messages_default()):
            from src.utils.encryption.channel_ratchet import (
                ratchet_encryption_licensed,
            )

            if (
                self._ratchet_manager is not None
                and ratchet_encryption_licensed()
                and msg_row.get("conversation_id")
            ):
                conversation_id_int = int(msg_row["conversation_id"])
                previous_interval = None
                try:
                    previous_interval = self._ratchet_manager.get_active_interval(
                        conversation_id_int
                    )
                except Exception:
                    previous_interval = None

                # SECURITY: fail closed if the ratchet cannot encrypt. The old
                # code caught every exception here and silently re-encrypted the
                # edited content with ``encrypt_message`` (the legacy per-message
                # keyring). That key is shared by every message, is never rotated
                # by ratchet split-on-delete, and is held by any device that once
                # loaded the message keyring -- so a ratchet failure downgraded an
                # edit to a scheme that stale devices can still decrypt. The send
                # path has no such fallback; edits must match it and abort rather
                # than downgrade. Notification failures stay best-effort below.
                ratchet_result = self._ratchet_manager.encrypt(
                    conversation_id=conversation_id_int,
                    message_id=message_id,
                    plaintext=final_content.encode("utf-8"),
                    now=now,
                )
                final_content = ratchet_result.envelope

                # Editing an out-of-interval message silently opens a new
                # interval (closing the previously active one). Clients
                # caching the active key MUST be told, exactly like the
                # send/delete paths, or their next decryption fails.
                if previous_interval is not None and int(
                    ratchet_result.interval_id
                ) != int(previous_interval.interval_id):
                    try:
                        from src.utils.encryption.channel_ratchet import (
                            notify_ratchet_update,
                        )

                        notify_ratchet_update(
                            conversation_id=conversation_id_int,
                            update_data={
                                "reason": "rotation",
                                "new_interval_id": int(ratchet_result.interval_id),
                                "at_message_id": int(message_id),
                                "edited_message_id": int(message_id),
                                "at": int(now),
                            },
                        )
                    except Exception as e:
                        logger.debug(
                            f"Ratchet rotation broadcast scheduling failed: {e}"
                        )
            else:
                final_content = encrypt_message(final_content, message_id)

        # Capture the exact prior content and the revision validated from the
        # row read above. A concurrent edit must not make us record its
        # content as ours, nor let a stale revision pass the check twice.
        try:
            prior_content = self._repo.row_to_model(msg_row).content
        except Exception:
            prior_content = None
        expected_revision = int(
            msg_row.get("edited_at") or msg_row.get("updated_at") or 0
        )

        # Compare-and-swap: the no-op check above is read-then-write (TOCTOU),
        # so two concurrent applications of the SAME edit can both see the old
        # content index and both proceed. The revision predicate lives in the
        # single UPDATE, so only one can advance the message; the loser fails
        # closed (409) before recording history, touching search/cache state,
        # or returning success to a caller that would broadcast a second
        # MESSAGE_UPDATE. Repos without the CAS API keep last-write-wins.
        updated_row = None
        _cas = getattr(self._repo, "update_content_if_revision", None)
        if callable(_cas):
            applied = _cas(
                message_id,
                expected_revision,
                final_content,
                now,
                content_index=content_idx,
            )
            if not applied:
                raise MessageConflictError(
                    "Message was modified by another request; refresh and retry",
                    expected=expected_revision,
                    actual=None,
                )
            # The repository returns the authoritative post-update row; reuse
            # it below instead of re-reading the same row through get_message.
            if isinstance(applied, dict):
                updated_row = applied
        else:
            self._repo.update_content(
                message_id, final_content, now, content_index=content_idx
            )

        # Record the PRIOR content only for the edit that actually landed, so
        # a replayed/concurrent edit cannot append a duplicate history row.
        if prior_content is not None:
            try:
                from ..edit_history import EditHistoryService

                history_svc = EditHistoryService(
                    self._db,
                    self._participant_svc,
                    encryption_enabled=get_encrypt_messages_default(),
                )
                # ``msg_row`` was just fetched and fully authorized above
                # (existence, deletion, authorship, participation, live
                # channel view). Hand it over instead of making record_edit
                # repeat the row read and the participant probe.
                history_svc.record_edit(
                    user_id, message_id, prior_content, validated_msg_row=msg_row
                )
            except Exception as exc:
                logger.debug(f"Failed to record edit history for {message_id}: {exc}")
        # Rebuild the per-word search blind indexes for the new plaintext so
        # substring search keeps working after edits (see send path).
        try:
            token_indexes = self._repo.content_token_indexes(
                content_result.sanitized_content
            )
            self._repo.set_content_tokens(message_id, token_indexes)
        except Exception as exc:
            logger.debug(f"Failed to refresh search tokens for {message_id}: {exc}")

        try:
            search_index_message(
                message_id,
                content_result.sanitized_content,
                {
                    "author_id": user_id,
                    "conversation_id": msg_row["conversation_id"],
                    "created_at": msg_row["created_at"],
                    "source_updated_at": now,
                },
            )
        except Exception as e:
            logger.debug(f"Failed to update search index for message {message_id}: {e}")

        cache_delete(f"msg:obj:{message_id}")

        if updated_row is not None:
            # Hydrate from the row the CAS UPDATE returned. get_message would
            # re-read that same row and re-run the participation and live
            # channel-read gates this call already enforced, so only the
            # edit-independent pin/attachment rows are fetched. The cached
            # payload and TTL match get_message exactly.
            pin_info = self._pin_repo.get_by_message(message_id)
            msg = self._repo.row_to_model(updated_row, pin_info)
            att_rows = self._attachment_repo.get_by_message(message_id)
            msg.attachments = [
                self._attachment_repo.row_to_model(row) for row in att_rows
            ]
            cache_set(f"msg:obj:{message_id}", msg, ttl=3600)
            return msg

        msg = self.get_message(user_id, message_id)
        if msg is None:
            raise MessageNotFoundError("Failed to retrieve updated message")

        cache_set(f"msg:obj:{message_id}", msg, ttl=3600)
        return msg

    def update_message_metadata(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        metadata: Optional[Dict[str, Any]],
        merge: bool = True,
    ) -> Message:
        """Update message metadata."""
        msg_row = self._repo.get_by_id(message_id)
        if not msg_row or msg_row.get("deleted"):
            raise MessageNotFoundError("Message not found")

        # Re-check membership at write time instead of trusting a prior read.
        # Authorship alone is not sufficient: a user who was removed from the
        # conversation (kick/ban/DM leave) after posting must not keep mutating
        # that message's metadata. Mirror edit_message's oracle so a
        # non-participant sees the same 404 as a missing message and cannot
        # probe message existence in a conversation they no longer belong to.
        if not self._participant_svc.is_participant(
            msg_row["conversation_id"], user_id
        ):
            raise MessageNotFoundError("Message not found")

        if msg_row["author_id"] != user_id:
            raise MessageAccessDeniedError("Can only update metadata on own messages")

        existing_metadata = (
            self._repo._json_loads(msg_row["metadata"])
            if msg_row.get("metadata")
            else None
        )
        if merge and existing_metadata and metadata:
            merged = {**existing_metadata, **metadata}
        elif merge and existing_metadata and metadata is None:
            merged = existing_metadata
        else:
            merged = metadata

        now = self._get_timestamp()
        self._repo.update_metadata(message_id, merged, now)

        cache_delete(f"msg:obj:{message_id}")

        msg = self.get_message(user_id, message_id)
        if msg is None:
            raise MessageNotFoundError("Failed to retrieve updated message")
        cache_set(f"msg:obj:{message_id}", msg, ttl=3600)
        return msg

    def automod_remove_message(
        self,
        message_id: SnowflakeID,
        violation_id: Optional[SnowflakeID] = None,
        rule_name: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Optional[Message]:
        """Replace a message with an AutoMod removal placeholder.

        Called by the AutoMod engine (async AI moderation) to 'delete' a
        message by replacing its content. Rendering is driven by the
        ``automod_removed`` metadata flag, never by content text, so users
        typing the placeholder phrase are unaffected. The stored violation id
        lets admins deep-link to the matching audit-log entry.

        This is a system-level operation: it intentionally bypasses the
        per-user edit/delete permission checks. The AutoMod boundary enforces
        ``__system_context__`` before invoking it.
        """
        msg_row = self._repo.get_by_id(message_id)
        if not msg_row:
            return None

        now = self._get_timestamp()
        existing_metadata = (
            self._repo._json_loads(msg_row.get("metadata"))
            if msg_row.get("metadata")
            else {}
        )
        existing_metadata.update(
            {
                "automod_removed": True,
                "automod_violation_id": violation_id,
                "automod_rule": rule_name,
                "automod_reason": reason,
                "automod_removed_at": now,
            }
        )

        # mark_edited=False: a system removal is NOT a user edit and must
        # never surface an "edited" indicator to clients.
        self._repo.update_content(
            message_id,
            "",
            now,
            content_index="",
            mark_edited=False,
        )
        self._repo.update_metadata(message_id, existing_metadata, now)

        # Blank the search tokens so the removed content stops matching.
        try:
            self._repo.set_content_tokens(message_id, [])
        except Exception as exc:
            logger.debug(f"Failed to clear search tokens for {message_id}: {exc}")
        try:
            search_remove_from_index(message_id)
        except Exception as e:
            logger.debug(f"Failed to update search index for {message_id}: {e}")

        cache_delete(f"msg:obj:{message_id}")

        # Build the updated message directly (system call: no participant check).
        try:
            updated_row = self._repo.get_by_id(message_id)
            if not updated_row:
                return None
            pin_info = self._pin_repo.get_by_message(message_id)
            msg = self._repo.row_to_model(updated_row, pin_info)
            msg.attachments = self._attachment_repo.get_by_message(message_id)
        except Exception as exc:
            logger.warning(
                f"Failed to reload message {message_id} after removal: {exc}"
            )
            return None
        cache_set(f"msg:obj:{message_id}", msg, ttl=3600)
        return msg

    def delete_message(
        self, user_id: SnowflakeID, message_id: SnowflakeID, hard_delete: bool = False
    ) -> bool:
        """Delete a message.

        Authorization: the message author, a conversation OWNER/ADMIN, or —
        when the conversation is backed by a server channel — a user holding
        the server ``messages.manage`` permission on that channel.
        """
        msg_row = self._repo.get_by_id(message_id)
        if not msg_row:
            raise MessageNotFoundError("Message not found")

        # Participation is granted to every member of a server regardless of
        # the per-channel ``channels.view`` grant. The URL-id gate can be
        # addressed by the backing conversation-id alias, and internal/service
        # callers bypass the route gate entirely. Re-check the live view grant
        # on the channel backing this message's conversation here as well,
        # mirroring delete_messages_bulk. Fail closed with the same
        # 404-equivalent oracle used for non-participants.
        if not _can_view_conversation_messages(user_id, msg_row["conversation_id"]):
            raise MessageNotFoundError("Message not found")

        # Authorship is not a standing write grant. A user who authored a
        # message but was later removed from the conversation (kick/ban/group
        # leave) must not keep deleting messages in a conversation they can no
        # longer view, including hard-deleting them. Every sibling write path
        # (edit_message/update_message_metadata/pin/...) re-checks membership;
        # the author branch of delete failed open. Fail closed with the same
        # MessageNotFoundError oracle as edit/metadata so a removed author
        # cannot probe message existence through the delete path.
        # SECURITY: author_id is projected from the authoritative
        # msg_messages row and must be a genuine int before it proves
        # authorship; a coercible malformed value must not promote a
        # non-author participant to author (see _is_genuine_author).
        is_author = _is_genuine_author(msg_row["author_id"], user_id)
        if is_author and not self._participant_svc.is_participant(
            msg_row["conversation_id"], user_id
        ):
            raise MessageNotFoundError("Message not found")

        can_delete = is_author
        if not can_delete:
            participant = self._participant_svc.get_participant(
                msg_row["conversation_id"], user_id
            )
            if participant and participant.role in [
                ParticipantRole.OWNER,
                ParticipantRole.ADMIN,
            ]:
                can_delete = True
        if not can_delete and _is_server_message_moderator(
            user_id, msg_row["conversation_id"]
        ):
            can_delete = True

        if not can_delete:
            raise MessageAccessDeniedError("Cannot delete this message")

        now = self._get_timestamp()
        if hard_delete:
            self._repo.hard_delete(message_id)
            from src.utils.encryption.channel_ratchet import (
                ratchet_encryption_licensed,
            )

            if self._ratchet_manager is not None and ratchet_encryption_licensed():
                try:
                    new_interval = self._ratchet_manager.split_on_delete(
                        conversation_id=msg_row["conversation_id"],
                        deleted_message_id=message_id,
                        now_ms=now,
                    )
                    if new_interval is not None:
                        try:
                            from src.utils.encryption.channel_ratchet import (
                                notify_ratchet_update,
                            )

                            notify_ratchet_update(
                                conversation_id=int(msg_row["conversation_id"]),
                                update_data={
                                    "reason": "split",
                                    "new_interval_id": int(new_interval.interval_id),
                                    "at_message_id": int(new_interval.start_message_id),
                                    "deleted_message_id": int(message_id),
                                    "at": int(now),
                                },
                            )
                        except Exception as e:
                            logger.debug(
                                f"Ratchet split broadcast scheduling failed: {e}"
                            )
                except Exception as e:
                    logger.debug(f"Ratchet split-on-delete failed: {e}")
        else:
            self._repo.soft_delete(message_id, now)

        try:
            search_remove_from_index(message_id)
        except Exception as e:
            logger.debug(
                f"Failed to remove message {message_id} from search index: {e}"
            )

        cache_delete(f"msg:obj:{message_id}")

        try:
            client = get_client()
            if client:
                client.delete(f"recent_messages:{msg_row['conversation_id']}")
        except Exception as cache_error:
            # Cache eviction is advisory; the edit is already committed.
            logger.debug(f"recent message cache evict failed: {cache_error}")

        self._cleanup_thread_links(message_id)

        _invalidate_unread_after_delete()
        _invalidate_pinned_list_after_delete()

        return True

    def delete_messages_bulk(
        self,
        user_id: SnowflakeID,
        message_ids: List[SnowflakeID],
        hard_delete: bool = False,
        conversation_id: Optional[SnowflakeID] = None,
    ) -> Dict[str, Any]:
        """Delete multiple messages in bulk.

        When ``conversation_id`` (the requested channel) is provided every
        candidate message is scoped to that channel: only messages whose
        ``conversation_id`` matches the requested conversation — or the
        conversation linked to the requested server channel — are eligible.
        Messages belonging to any other conversation are reported as failed
        even if the caller could otherwise delete them.

        Authorization per message: author match, conversation OWNER/ADMIN,
        or server ``messages.manage`` on the backing server channel.

        Request size is capped at ``BULK_DELETE_MAX_IDS`` (100), matching
        the BulkDeleteRequest schema limit.
        """
        if len(message_ids) > BULK_DELETE_MAX_IDS:
            raise InvalidContentError(
                f"Cannot bulk-delete more than {BULK_DELETE_MAX_IDS} messages"
            )

        scope: Optional[set] = None
        if conversation_id is not None:
            scope = _resolve_channel_conversation_scope(int(conversation_id))

        # Cache the per-conversation backing-channel view decision: a batch
        # usually targets one channel, and no request may drive unbounded
        # server lookups.
        view_cache: Dict[int, bool] = {}
        # The remaining live authorization lookups are functions of the same
        # (conversation, caller) pair: a bulk delete is scoped to one channel,
        # so every message asks the identical participation/ownership/moderator
        # question. Memoize them per conversation for THIS request only (never
        # shared across requests), mirroring view_cache. Without this a
        # 100-message batch issues 100 identical participant queries.
        participant_cache: Dict[int, bool] = {}
        role_cache: Dict[int, Any] = {}
        moderator_cache: Dict[int, bool] = {}

        success_count = 0
        deleted_ids: List[SnowflakeID] = []
        failed_ids: List[SnowflakeID] = []
        now = self._get_timestamp()

        # PERF: one batched row read replaces up to BULK_DELETE_MAX_IDS (100)
        # single-row get_by_id round trips. Rows are indexed by id while the
        # loop still walks message_ids in caller order, so failed/deleted id
        # ordering, per-message authorisation, per-message cleanup and the
        # caller's single bulk-delete event are all unchanged. The batch SELECT
        # has no deleted=0 predicate (matching get_by_id), so tombstones and
        # duplicate ids behave identically. Managers without a bulk accessor -
        # or a failed batch read - keep the original per-id path.
        rows_by_id: Dict[int, Any] = {}
        batch_getter = getattr(self._repo, "get_batch_by_ids", None)
        batch_rows: Any = None
        if callable(batch_getter):
            try:
                batch_rows = batch_getter(message_ids)
            except Exception as e:
                logger.debug(f"Bulk delete batch row fetch failed: {e}")
        if batch_rows is not None:
            rows_by_id = {int(row["id"]): row for row in batch_rows}
        else:
            for mid in message_ids:
                row = self._repo.get_by_id(mid)
                if row is not None:
                    rows_by_id[int(mid)] = row

        # PERF: the per-row repository deletes used to commit individually (SQLite
        # runs with isolation_level=None). A batch of N messages therefore paid N
        # fsync/commit boundaries. Hold the entire batch in ONE transaction: the
        # DB skips a statement-level commit while in_transaction is set, so the
        # per-row soft_delete/hard_delete calls below no longer commit. Every
        # authorization verdict, failed-id bookkeeping, cleanup and caller order
        # stays inside the loop unchanged. DB doubles without transaction control
        # keep the legacy autocommit path.
        supports_txn = (
            hasattr(self._repo, "begin_transaction")
            and hasattr(self._repo, "commit")
            and hasattr(self._repo, "rollback")
        )
        if supports_txn:
            self._repo.begin_transaction()
        try:
            for message_id in message_ids:
                try:
                    msg_row = rows_by_id.get(int(message_id))
                    if not msg_row:
                        failed_ids.append(message_id)
                        continue

                    if (
                        scope is not None
                        and int(msg_row["conversation_id"]) not in scope
                    ):
                        failed_ids.append(message_id)
                        continue

                    # Participation (and even a seeded OWNER role) is not proof of
                    # channels.view. The URL-id gate can be addressed by the
                    # conversation alias, so re-check the live view grant on the
                    # channel backing this message's conversation here as well.
                    msg_conv = int(msg_row["conversation_id"])
                    if msg_conv not in view_cache:
                        view_cache[msg_conv] = _can_view_conversation_messages(
                            user_id, msg_conv
                        )
                    if not view_cache[msg_conv]:
                        failed_ids.append(message_id)
                        continue

                    # Same strict authorship gate as delete_message; a
                    # coercible author row must not grant bulk deletion.
                    can_delete = _is_genuine_author(msg_row["author_id"], user_id)
                    if can_delete:
                        if msg_conv not in participant_cache:
                            participant_cache[msg_conv] = bool(
                                self._participant_svc.is_participant(
                                    msg_row["conversation_id"], user_id
                                )
                            )
                        if not participant_cache[msg_conv]:
                            # A removed author keeps no bulk-delete handle either;
                            # mirror delete_message and report the id as failed.
                            failed_ids.append(message_id)
                            continue
                    if not can_delete:
                        if msg_conv not in role_cache:
                            role_cache[msg_conv] = (
                                self._participant_svc.get_participant(
                                    msg_row["conversation_id"], user_id
                                )
                            )
                        participant = role_cache[msg_conv]
                        if participant and participant.role in [
                            ParticipantRole.OWNER,
                            ParticipantRole.ADMIN,
                        ]:
                            can_delete = True
                    if not can_delete:
                        if msg_conv not in moderator_cache:
                            moderator_cache[msg_conv] = bool(
                                _is_server_message_moderator(
                                    user_id, msg_row["conversation_id"]
                                )
                            )
                        if moderator_cache[msg_conv]:
                            can_delete = True

                    if not can_delete:
                        failed_ids.append(message_id)
                        continue

                    if hard_delete:
                        self._repo.hard_delete(message_id)
                    else:
                        self._repo.soft_delete(message_id, now)

                    # Cleanup parity with single delete_message: soft-deleted
                    # messages must leave the search index and the per-conversation
                    # recent-messages cache too, or they stay searchable and can
                    # be resurrected from cache until TTL.
                    try:
                        search_remove_from_index(message_id)
                    except Exception as e:
                        logger.debug(
                            f"Failed to remove message {message_id} from search index: {e}"
                        )

                    cache_delete(f"msg:obj:{message_id}")

                    try:
                        client = get_client()
                        if client:
                            client.delete(
                                f"recent_messages:{msg_row['conversation_id']}"
                            )
                    except Exception as cache_error:
                        logger.debug(
                            f"recent message cache evict failed: {cache_error}"
                        )

                    self._cleanup_thread_links(message_id)

                    success_count += 1
                    deleted_ids.append(message_id)
                except Exception as e:
                    logger.error(f"Failed to delete message {message_id}: {e}")
                    failed_ids.append(message_id)

            if supports_txn:
                self._repo.commit()
        except Exception:
            if supports_txn:
                self._repo.rollback()
            raise

        if success_count:
            _invalidate_unread_after_delete()
            _invalidate_pinned_list_after_delete()

        return {
            "success_count": success_count,
            "deleted_ids": deleted_ids,
            "failed_count": len(failed_ids),
            "failed_ids": failed_ids,
        }

    def archive_messages_bulk(
        self,
        user_id: SnowflakeID,
        message_ids: List[SnowflakeID],
    ) -> Dict[str, Any]:
        """Archive multiple messages.

        Request size is capped at ``BULK_ARCHIVE_MAX_IDS`` (100) so a single
        call cannot be used to drive unbounded database work — the same bound
        the bulk-delete path enforces.
        """
        if len(message_ids) > BULK_ARCHIVE_MAX_IDS:
            raise InvalidContentError(
                f"Cannot bulk-archive more than {BULK_ARCHIVE_MAX_IDS} messages"
            )

        import json

        success_count = 0
        failed_ids: List[SnowflakeID] = []
        now = self._get_timestamp()

        for message_id in message_ids:
            try:
                msg_row = self._repo.get_by_id(message_id)
                if not msg_row:
                    failed_ids.append(message_id)
                    continue

                can_archive = False
                participant = self._participant_svc.get_participant(
                    msg_row["conversation_id"], user_id
                )
                if participant and participant.role in [
                    ParticipantRole.OWNER,
                    ParticipantRole.ADMIN,
                ]:
                    can_archive = True

                if not can_archive:
                    failed_ids.append(message_id)
                    continue

                metadata: Dict[str, Any] = {}
                if msg_row.get("metadata"):
                    try:
                        metadata = json.loads(msg_row["metadata"])
                    except (json.JSONDecodeError, TypeError):
                        pass

                metadata["archived"] = True
                metadata["archived_by"] = user_id
                metadata["archived_at"] = now

                self._repo.update_metadata(message_id, metadata, now)
                success_count += 1
            except Exception as e:
                logger.error(f"Failed to archive message {message_id}: {e}")
                failed_ids.append(message_id)

        return {
            "success_count": success_count,
            "failed_count": len(failed_ids),
            "failed_ids": failed_ids,
        }
