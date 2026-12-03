import utils.logger as logger
from typing import Optional

from ..models import Thread, ThreadType, ThreadState, AutoArchiveDuration
from ..exceptions import (
    ThreadError,
    ThreadNameError,
    MessageNotFoundError,
    ChannelNotFoundError,
)

from .helpers import _get_channel, _get_message
from .protocol import ThreadProtocol


class ThreadCreationMixin(ThreadProtocol):
    MAX_THREAD_NAME_LENGTH = 100

    def _validate_thread_name(self, name: str) -> str:
        if not name or not name.strip():
            raise ThreadNameError("Thread name cannot be empty")

        name = name.strip()
        if len(name) > self.MAX_THREAD_NAME_LENGTH:
            raise ThreadNameError(
                f"Thread name cannot exceed {self.MAX_THREAD_NAME_LENGTH} characters",
                name,
            )

        return name

    def create_thread(
        self,
        user_id: int,
        channel_id: int,
        name: str,
        thread_type: ThreadType = ThreadType.PUBLIC,
        auto_archive_duration: AutoArchiveDuration = AutoArchiveDuration.ONE_DAY,
    ) -> Thread:
        name = self._validate_thread_name(name)

        channel = _get_channel(self._db, channel_id)
        if not channel:
            raise ChannelNotFoundError(f"Channel {channel_id} not found")

        server_id = channel["server_id"]

        # Creating a thread is a write into the parent channel: it must not
        # bypass the channel's own view/post gates. A server-scoped
        # ``threads.create_*`` grant can otherwise survive a channel override
        # that denies ``channels.view`` / ``messages.send`` on this channel,
        # letting a member spawn threads in a channel they cannot see or post
        # to. Re-check both here, fail-closed, on the resolved channel.
        self._require_permission(user_id, server_id, "channels.view", channel_id)
        self._require_permission(user_id, server_id, "messages.send", channel_id)

        if thread_type == ThreadType.PRIVATE:
            self._require_permission(
                user_id, server_id, "threads.create_private", channel_id
            )
        else:
            self._require_permission(
                user_id, server_id, "threads.create_public", channel_id
            )

        now = self._get_timestamp()
        thread_id = self._generate_id()

        name_encrypted = None
        stored_name = name
        if self._encrypt_thread_names:
            from src.utils.encryption import encrypt_data

            name_encrypted = encrypt_data(name)
            stored_name = "[encrypted]"

        conversation_id = None
        if self._messaging:
            try:
                conv = self._messaging.create_thread_conversation(
                    server_id, channel_id, name
                )
                conversation_id = conv.id
            except Exception as e:
                logger.warning(f"Failed to create conversation for thread: {e}")

        # The thread row and the creator's membership row are one
        # state: committing only the first would leave an active
        # thread whose member_count claims a member that does not
        # exist.
        self._db.begin_transaction()
        try:
            self._db.execute(
                """INSERT INTO thread_threads 
                   (id, channel_id, server_id, owner_id, name, name_encrypted, thread_type, state, 
                    auto_archive_duration, message_count, member_count, created_at, conversation_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    thread_id,
                    channel_id,
                    server_id,
                    user_id,
                    stored_name,
                    name_encrypted,
                    thread_type.value,
                    ThreadState.ACTIVE.value,
                    auto_archive_duration.value,
                    0,
                    1,
                    now,
                    conversation_id,
                ),
            )

            self._db.execute(
                """INSERT INTO thread_members (thread_id, user_id, joined_at)
                   VALUES (?, ?, ?)""",
                (thread_id, user_id, now),
            )
            self._db.commit()
        except Exception:
            try:
                self._db.rollback()
            except Exception as rollback_exc:
                logger.error(f"Failed to rollback thread creation: {rollback_exc}")
                raise
            raise

        logger.debug(
            f"Thread {thread_id} created by user {user_id} in channel {channel_id}"
        )

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def create_thread_from_message(
        self,
        user_id: int,
        message_id: int,
        name: str,
        thread_type: ThreadType = ThreadType.PUBLIC,
        auto_archive_duration: AutoArchiveDuration = AutoArchiveDuration.ONE_DAY,
        expected_channel_id: Optional[int] = None,
    ) -> Thread:
        name = self._validate_thread_name(name)

        if expected_channel_id is not None:
            try:
                expected_channel_id = int(expected_channel_id)
            except (TypeError, ValueError):
                raise ChannelNotFoundError(f"Channel {expected_channel_id} not found")

        message = _get_message(self._db, message_id)
        if not message:
            raise MessageNotFoundError(f"Message {message_id} not found")

        existing = self._db.fetch_one(
            "SELECT id FROM thread_threads WHERE parent_message_id = ? AND deleted = 0",
            (message_id,),
        )
        if existing:
            raise ThreadError("A thread already exists for this message")

        conversation_id = message["conversation_id"]
        channel_id = None

        conv_row = self._db.fetch_one(
            "SELECT metadata FROM msg_conversations WHERE id = ?",
            (conversation_id,),
        )
        if conv_row and conv_row.get("metadata"):
            try:
                import json

                metadata = json.loads(conv_row["metadata"])
                channel_id = metadata.get("channel_id")
            except (TypeError, ValueError, AttributeError) as metadata_error:
                # A conversation without usable metadata simply has no channel.
                logger.debug(
                    f"thread conversation metadata unreadable: {metadata_error}"
                )

        if not channel_id:
            channel_id = message.get("channel_id")

        if not channel_id:
            raise ThreadError("Cannot determine channel_id for thread creation")

        # URL/body channel binding: the resolved parent-message channel
        # must match the channel the caller addressed, otherwise a thread
        # could be spawned into a channel the request never mentioned.
        if expected_channel_id is not None and int(channel_id) != int(
            expected_channel_id
        ):
            raise ChannelNotFoundError(
                f"Message {message_id} is not in channel {expected_channel_id}"
            )

        channel_row = self._db.fetch_one(
            "SELECT server_id FROM srv_channels WHERE id = ?",
            (channel_id,),
        )

        if not channel_row or not channel_row["server_id"]:
            raise ThreadError("Threads can only be created in server channels")

        server_id = channel_row["server_id"]

        # Same channel gate as ``create_thread``: the parent-message channel
        # must be one the caller can view and post in, even when the
        # ``threads.create_*`` grant comes from a server-wide role.
        self._require_permission(user_id, server_id, "channels.view", channel_id)
        self._require_permission(user_id, server_id, "messages.send", channel_id)

        if thread_type == ThreadType.PRIVATE:
            self._require_permission(
                user_id, server_id, "threads.create_private", channel_id
            )
        else:
            self._require_permission(
                user_id, server_id, "threads.create_public", channel_id
            )

        now = self._get_timestamp()
        thread_id = self._generate_id()

        name_encrypted = None
        stored_name = name
        if self._encrypt_thread_names:
            from src.utils.encryption import encrypt_data

            name_encrypted = encrypt_data(name)
            stored_name = "[encrypted]"

        conversation_id = None
        if self._messaging:
            try:
                conv = self._messaging.create_thread_conversation(
                    server_id, channel_id, name
                )
                conversation_id = conv.id
            except Exception as e:
                logger.warning(f"Failed to create conversation for thread: {e}")

        # The thread row and the creator's membership row are one
        # state: committing only the first would leave an active
        # thread whose member_count claims a member that does not
        # exist.
        self._db.begin_transaction()
        try:
            self._db.execute(
                """INSERT INTO thread_threads 
                   (id, channel_id, server_id, owner_id, name, name_encrypted, thread_type, state,
                    parent_message_id, auto_archive_duration, message_count, member_count, 
                    created_at, conversation_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    thread_id,
                    channel_id,
                    server_id,
                    user_id,
                    stored_name,
                    name_encrypted,
                    thread_type.value,
                    ThreadState.ACTIVE.value,
                    message_id,
                    auto_archive_duration.value,
                    0,
                    1,
                    now,
                    conversation_id,
                ),
            )

            self._db.execute(
                """INSERT INTO thread_members (thread_id, user_id, joined_at)
                   VALUES (?, ?, ?)""",
                (thread_id, user_id, now),
            )
            self._db.commit()
        except Exception:
            try:
                self._db.rollback()
            except Exception as rollback_exc:
                logger.error(f"Failed to rollback thread creation: {rollback_exc}")
                raise
            raise

        logger.debug(
            f"Thread {thread_id} created from message {message_id} by user {user_id}"
        )

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result
