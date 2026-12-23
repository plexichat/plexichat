"""
Channel and category handler for server operations.
"""

import re
from typing import Optional, List, Union, Any
import utils.logger as logger
from src.core.base import SnowflakeID
from ..models import (
    Channel,
    ChannelCategory,
    ChannelTopicHistoryEntry,
    ChannelType,
    AuditLogAction,
)
from ..exceptions import (
    ChannelNotFoundError,
    CategoryNotFoundError,
    InvalidChannelNameError,
    InvalidChannelSettingError,
    ServerAccessDeniedError,
    ServerNotFoundError,
)
from ..permission_utils import has_permission as check_permission
from ..slowmode import SLOWMODE_MAX_SECONDS, SLOWMODE_MIN_SECONDS
from src.core.servers.validation import coerce_channel_type
from ..manager.converters import _row_to_channel, _row_to_category
from src.core.database import cache_delete, valkey_available
from src.core.database.cache import cached, invalidate_pattern


# The stored history is pruned to this many rows per channel on every write,
# so an endlessly edited topic cannot grow the table without bound. Reads are
# separately capped at MAX_TOPIC_HISTORY_READ entries per request.
MAX_TOPIC_HISTORY_ENTRIES = 50
MAX_TOPIC_HISTORY_READ = 20


class ChannelHandler:
    def __init__(self, manager):
        self.manager = manager
        self.db = manager._db

    def validate_channel_name(
        self, name: str, channel_type: ChannelType = ChannelType.TEXT
    ) -> str:
        """Validate and sanitize channel name."""
        if not name or not name.strip():
            raise InvalidChannelNameError("Channel name cannot be empty")

        name = name.strip()

        # Strict ASCII-only hyphenated naming for text-based channels
        if channel_type in (ChannelType.TEXT, ChannelType.ANNOUNCEMENT):
            name = name.lower()
            name = re.sub(r"[^a-z0-9]+", "-", name)
            name = name.strip("-")

            if not name:
                raise InvalidChannelNameError(
                    "Channel name must contain alphanumeric characters"
                )
        else:
            name = re.sub(r"\s+", " ", name)
            name = re.sub(r"[^\x20-\x7E]", "", name)
            name = name.strip()

        max_len = self.manager._config.get("channel_name_max_length", 100)
        if len(name) > max_len:
            raise InvalidChannelNameError(
                f"Channel name cannot exceed {max_len} characters", name
            )

        return name

    def _encode_topic_history_text(self, topic: Optional[str]) -> Optional[str]:
        """Encode a topic for history storage like srv_channels stores it."""
        if topic is None:
            return None
        # An empty topic (a clear) is stored as-is: it carries no content and
        # must stay distinguishable from "not supplied".
        if topic and self.manager._encrypt_descriptions:
            from src.utils.encryption import encrypt_data

            return encrypt_data(topic)
        return topic

    def _decode_topic_history_text(self, stored: Any) -> str:
        """Decode a stored history topic; a cleared entry decodes to ``""``."""
        if not stored:
            return ""
        if self.manager._encrypt_descriptions:
            from src.utils.encryption import decrypt_data

            try:
                return decrypt_data(stored) or ""
            except Exception as e:
                logger.warning(f"Failed to decrypt channel topic history: {e}")
                return ""
        return stored

    def _record_topic_history(
        self,
        channel_id: SnowflakeID,
        topic: Optional[str],
        changed_by: SnowflakeID,
        changed_at: int,
    ) -> None:
        """Append one topic change and prune the channel's oldest rows.

        Called inside the channel-update transaction, so a failed history write
        rolls the topic change back instead of leaving them out of step. A
        cleared topic is recorded as an empty entry, not skipped.
        """
        self.db.execute(
            "INSERT INTO srv_channel_topic_history "
            "(id, channel_id, topic_encrypted, changed_by, changed_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                self.manager._generate_id(),
                channel_id,
                self._encode_topic_history_text(topic),
                changed_by,
                changed_at,
            ),
        )
        # Cap the stored history per channel: keep the newest rows and drop
        # everything older. The subquery form is valid on SQLite and
        # PostgreSQL and reuses the (channel_id, changed_at) index.
        self.db.execute(
            "DELETE FROM srv_channel_topic_history WHERE channel_id = ? AND id NOT IN ("
            "SELECT id FROM srv_channel_topic_history WHERE channel_id = ? "
            "ORDER BY changed_at DESC, id DESC LIMIT ?)",
            (channel_id, channel_id, MAX_TOPIC_HISTORY_ENTRIES),
        )

    def get_topic_history(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        limit: int = MAX_TOPIC_HISTORY_READ,
    ) -> List[ChannelTopicHistoryEntry]:
        """Return a channel's recent topic changes, newest first.

        The caller must be able to view the channel; anything else (missing,
        deleted, or not visible to them) raises ``ChannelNotFoundError`` so the
        route can answer 404 without disclosing the channel's existence.
        ``limit`` is clamped to 1..MAX_TOPIC_HISTORY_READ.
        """
        channel = self.manager.get_channel(channel_id, user_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")
        try:
            safe_limit = int(limit)
        except (TypeError, ValueError):
            safe_limit = MAX_TOPIC_HISTORY_READ
        safe_limit = max(1, min(safe_limit, MAX_TOPIC_HISTORY_READ))
        rows = (
            self.db.fetch_all(
                "SELECT id, channel_id, topic_encrypted, changed_by, changed_at "
                "FROM srv_channel_topic_history WHERE channel_id = ? "
                "ORDER BY changed_at DESC, id DESC LIMIT ?",
                (channel_id, safe_limit),
            )
            or []
        )
        entries: List[ChannelTopicHistoryEntry] = []
        for row in rows:
            entries.append(
                ChannelTopicHistoryEntry(
                    id=row["id"],
                    channel_id=row["channel_id"],
                    topic=self._decode_topic_history_text(row["topic_encrypted"]),
                    changed_by=row["changed_by"],
                    changed_at=row["changed_at"],
                )
            )
        return entries

    def _audit_channel_create_denial(
        self, user_id: SnowflakeID, server_id: SnowflakeID, reason: str
    ) -> None:
        """Record a refused channel creation in the forced DB audit sink.

        Successful creations write a ``CHANNEL_CREATE`` row; the refusal used
        to be silent. Only one fixed reason reaches the sink -- never a
        channel name, topic, payload or raw IP -- and a failed audit write
        must never turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_channel.create",
                "server_channel",
                server_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit channel-create denial: {exc}")

    def create_channel(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
        channel_type: Union[ChannelType, str] = ChannelType.TEXT,
        category_id: Optional[SnowflakeID] = None,
        topic: Optional[str] = None,
        nsfw: bool = False,
        slowmode_seconds: int = 0,
        read_receipts_enabled: bool = True,
    ) -> Optional[Channel]:
        """Create a new channel in a server."""
        server = self.manager.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        try:
            self.manager.require_permission(user_id, server_id, "channels.manage")
        except Exception:
            # A caller without a server-wide channels.manage grant is refused
            # here. The success path writes a CHANNEL_CREATE row, so the
            # refusal must leave the same forced-DB operator trail with a
            # single fixed reason instead of an invisible 403.
            self._audit_channel_create_denial(
                user_id, server_id, "channel_create_denied"
            )
            raise

        channel_type = coerce_channel_type(channel_type)

        name = self.validate_channel_name(name, channel_type)

        if category_id:
            cat = self.db.fetch_one(
                "SELECT 1 FROM srv_categories WHERE id = ? AND server_id = ?",
                (category_id, server_id),
            )
            if not cat:
                raise CategoryNotFoundError("Category not found")

        pos_row = self.db.fetch_one(
            "SELECT COALESCE(MAX(position), -1) + 1 as next_pos FROM srv_channels WHERE server_id = ?",
            (server_id,),
        )
        position = pos_row["next_pos"] if pos_row else 0

        now = self.manager._get_timestamp()
        channel_id = self.manager._generate_id()

        # Store topic in topic_encrypted column (or topic column for backward compat)
        # If encryption is enabled, encrypt it; otherwise, store as plaintext
        topic_encrypted = None
        if topic:
            if self.manager._encrypt_descriptions:
                from src.utils.encryption import encrypt_data

                topic_encrypted = encrypt_data(topic)
            else:
                topic_encrypted = topic

        # After migration 029, unencrypted topic column no longer exists.
        # Always use topic_encrypted (encrypted or plaintext based on config).
        self.db.execute(
            """INSERT INTO srv_channels 
               (id, server_id, name, channel_type, category_id, position, topic_encrypted, nsfw, slowmode_seconds, read_receipts_enabled, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                channel_id,
                server_id,
                name,
                channel_type.value,
                category_id,
                position,
                topic_encrypted,
                1 if nsfw else 0,
                slowmode_seconds,
                1 if read_receipts_enabled else 0,
                now,
                now,
            ),
        )

        if (
            channel_type in (ChannelType.TEXT, ChannelType.ANNOUNCEMENT)
            and self.manager._messaging
        ):
            conv = None
            try:
                conv = (
                    self.manager._messaging.create_server_channel_conversation(
                        server_id, channel_id
                    )
                    if hasattr(
                        self.manager._messaging, "create_server_channel_conversation"
                    )
                    else None
                )
                if conv:
                    self.db.execute(
                        "UPDATE srv_channels SET conversation_id = ? WHERE id = ?",
                        (conv.id, channel_id),
                    )
                    # The creator passed channels.manage and owns this
                    # channel: seed them as the conversation's first
                    # participant (OWNER) so they can read/send in the
                    # channel they just created. Without this, the owner
                    # can create channels but gets 404/denied on every
                    # message operation (only joiners were added via the
                    # member-join path). Uses the messaging manager's
                    # batch add (no owner/admin pre-check, which cannot
                    # pass for the first participant by definition).
                    try:
                        from src.core.messaging.models import ParticipantRole

                        self.manager._messaging.add_participant_to_conversations(
                            user_id, [conv.id], ParticipantRole.OWNER
                        )
                    except Exception as _part_e:
                        # Loud on purpose: a channel whose creator cannot
                        # participate is broken for its owner (message
                        # reads/writes 404). Never swallow silently.
                        logger.warning(
                            f"Creator participant seed failed for channel "
                            f"{channel_id}: {_part_e}"
                        )
            except Exception:
                if conv and hasattr(self.manager._messaging, "delete_conversation"):
                    try:
                        self.manager._messaging.delete_conversation(conv.id)
                    except Exception as cleanup_error:
                        logger.debug(
                            f"Failed to roll back conversation {getattr(conv, 'id', None)}: {cleanup_error}"
                        )
                self.db.execute("DELETE FROM srv_channels WHERE id = ?", (channel_id,))
                raise

        self.manager._log_audit(
            server_id,
            user_id,
            AuditLogAction.CHANNEL_CREATE,
            "channel",
            channel_id,
        )

        if valkey_available():
            cache_delete(f"server_channels:{server_id}")
        invalidate_pattern(f"server_channels:*{server_id}*")

        result = self.manager.get_channel(channel_id, user_id)
        if result:
            return result
        # Fallback: direct DB fetch if membership/permission check filtered it out
        row = self.db.fetch_one(
            "SELECT * FROM srv_channels WHERE id = ? AND deleted = 0", (channel_id,)
        )
        if row:
            return _row_to_channel(row, self.manager._encrypt_descriptions)
        return None

    def create_category(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
    ) -> ChannelCategory:
        """Create a new channel category."""
        self.manager.require_permission(user_id, server_id, "channels.manage")
        name = name.strip()
        if not name:
            raise InvalidChannelNameError("Category name cannot be empty")

        pos_row = self.db.fetch_one(
            "SELECT COALESCE(MAX(position), -1) + 1 as next_pos FROM srv_categories WHERE server_id = ?",
            (server_id,),
        )
        position = pos_row["next_pos"] if pos_row else 0

        now = self.manager._get_timestamp()
        cat_id = self.manager._generate_id()

        # SECURITY: ``channels.manage`` was resolved above, before the
        # position probe and id generation. ``update_role`` rewrites permission
        # bits under the shared 142 -> 143 advisory locks, so a revocation can
        # land in that gap and still mint a category with lost authority.
        # Re-derive the verdict under the shared namespace-143 lock held by
        # the transaction immediately before the INSERT, exactly as
        # ``update_channel`` does, and fail closed.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            self.manager.require_permission(user_id, server_id, "channels.manage")
            self.db.execute(
                """INSERT INTO srv_categories (id, server_id, name, position, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
                (cat_id, server_id, name, position, now, now),
            )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        row = self.db.fetch_one("SELECT * FROM srv_categories WHERE id = ?", (cat_id,))
        return _row_to_category(row)

    def delete_category(self, user_id: SnowflakeID, category_id: SnowflakeID) -> bool:
        """Delete a channel category."""
        category_row = self.db.fetch_one(
            "SELECT * FROM srv_categories WHERE id = ?", (category_id,)
        )
        if not category_row:
            raise CategoryNotFoundError("Category not found")

        server_id = category_row["server_id"]
        self.manager.require_permission(user_id, server_id, "channels.manage")
        self.db.execute(
            "UPDATE srv_channels SET category_id = NULL WHERE category_id = ?",
            (category_id,),
        )
        self.db.execute("DELETE FROM srv_categories WHERE id = ?", (category_id,))

        self.manager._log_audit(
            server_id, user_id, AuditLogAction.CHANNEL_DELETE, "category", category_id
        )
        return True

    def get_channels(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_type: Optional[ChannelType] = None,
    ) -> List[Channel]:
        """Get all channels in a server.

        The membership check is deliberately OUTSIDE the cached loader: it is
        an authorization boundary and must run on every call before any cache
        tier is consulted. A cached page therefore cannot keep granting a
        removed member access to the server's channels (even when an eviction
        on kick/ban/leave failed or was bypassed by a core-only caller).
        """
        if not self.manager._is_member(server_id, user_id):
            raise ServerAccessDeniedError("Not a member of this server")
        return self._get_channels_cached(user_id, server_id, channel_type)

    @cached(ttl=30, prefix="server_channels")
    def _get_channels_cached(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_type: Optional[ChannelType],
    ) -> List[Channel]:
        query = "SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0"
        params: List[Any] = [server_id]

        if channel_type:
            query += " AND channel_type = ?"
            params.append(channel_type.value)

        query += " ORDER BY position"
        rows = self.db.fetch_all(query, tuple(params))

        if not rows:
            return []

        # Optimization: Batch permission check
        channel_ids = [row["id"] for row in rows]
        perms_map = self.manager.role_handler.get_permissions_batch(
            user_id, server_id, channel_ids
        )

        channels = []
        for row in rows:
            cid = row["id"]
            perms = perms_map.get(cid, {})
            # If batch fails or returns empty for some reason, we default to denied (safe)
            # unless administrator (handled in get_permissions_batch)
            if check_permission(perms, "channels.view"):
                channels.append(
                    _row_to_channel(row, self.manager._encrypt_descriptions)
                )

        return channels

    def _audit_channel_update_denial(
        self, user_id: SnowflakeID, server_id: SnowflakeID, reason: str
    ) -> None:
        """Record a refused channel-settings update in the forced DB audit sink.

        Successful updates write a ``CHANNEL_UPDATE`` row; the refusal used to
        be silent. Only one fixed reason reaches the sink -- never a channel
        name, topic, payload or raw IP -- and a failed audit write must never
        turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_channel.update",
                "server_channel",
                server_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit channel-update denial: {exc}")

    def update_channel(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        name: Optional[str] = None,
        topic: Optional[str] = None,
        nsfw: Optional[bool] = None,
        slowmode_seconds: Optional[int] = None,
        read_receipts_enabled: Optional[bool] = None,
        category_id: Optional[SnowflakeID] = None,
        position: Optional[int] = None,
    ) -> Channel:
        """Update channel settings."""
        channel = self.manager.get_channel(channel_id, user_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")
        # channels.manage is a SERVER-scoped permission. Resolving it with a
        # channel_id applies per-channel overrides, which would let a member
        # granted channels.manage in a single channel delete/move/edit that
        # channel or rewrite its overrides. Check it at server scope so only a
        # genuine server-wide grant (or owner/administrator) authorizes these
        # channel-management writes.
        try:
            self.manager.require_permission(
                user_id, channel.server_id, "channels.manage"
            )
        except Exception:
            # A caller without a server-wide channels.manage grant is refused
            # here. The success path writes a CHANNEL_UPDATE row, so the
            # refusal must leave the same forced-DB operator trail with a
            # single fixed reason instead of an invisible 403.
            self._audit_channel_update_denial(
                user_id, channel.server_id, "channel_update_denied"
            )
            raise

        updates = []
        params = []
        changes = {}
        changed = False
        topic_changed = False

        if name is not None:
            name = self.validate_channel_name(name, channel.channel_type)
            if name != channel.name:
                changed = True
            updates.append("name = ?")
            params.append(name)
            changes["name"] = {"old": channel.name, "new": name}

        if topic is not None:
            # After migration 029, unencrypted topic column no longer exists.
            # Always use topic_encrypted (encrypted or plaintext based on config).
            topic_encrypted = None
            if topic:
                if self.manager._encrypt_descriptions:
                    from src.utils.encryption import encrypt_data

                    topic_encrypted = encrypt_data(topic)
                else:
                    topic_encrypted = topic

            # channel.topic is the decrypted plaintext (or the stored
            # plaintext when encryption is off), so compare like with
            # like; an empty topic is normalised to None on write.
            if (topic or None) != (channel.topic or None):
                changed = True
                topic_changed = True
            updates.append("topic_encrypted = ?")
            params.append(topic_encrypted)
            changes["topic"] = {"old": channel.topic, "new": topic}

        if nsfw is not None:
            if bool(nsfw) != bool(channel.nsfw):
                changed = True
            updates.append("nsfw = ?")
            params.append(1 if nsfw else 0)
            changes["nsfw"] = {"old": channel.nsfw, "new": nsfw}

        if slowmode_seconds is not None:
            # L1: the route schema caps slowmode to the shared range, but
            # internal callers bypass the schema entirely - enforce the same
            # bound at the handler so no entry point can persist an
            # out-of-range value.
            if not (SLOWMODE_MIN_SECONDS <= slowmode_seconds <= SLOWMODE_MAX_SECONDS):
                raise InvalidChannelSettingError(
                    "slowmode_seconds must be between "
                    f"{SLOWMODE_MIN_SECONDS} and {SLOWMODE_MAX_SECONDS}"
                )
            if slowmode_seconds != channel.slowmode_seconds:
                changed = True
            updates.append("slowmode_seconds = ?")
            params.append(slowmode_seconds)
            changes["slowmode_seconds"] = {
                "old": channel.slowmode_seconds,
                "new": slowmode_seconds,
            }

        if read_receipts_enabled is not None:
            if bool(read_receipts_enabled) != bool(channel.read_receipts_enabled):
                changed = True
            updates.append("read_receipts_enabled = ?")
            params.append(1 if read_receipts_enabled else 0)
            changes["read_receipts_enabled"] = {
                "old": channel.read_receipts_enabled,
                "new": read_receipts_enabled,
            }

        if category_id is not None:
            if category_id != 0:
                cat = self.db.fetch_one(
                    "SELECT 1 FROM srv_categories WHERE id = ? AND server_id = ?",
                    (category_id, channel.server_id),
                )
                if not cat:
                    raise CategoryNotFoundError("Category not found")
            new_category = category_id if category_id != 0 else None
            if new_category != channel.category_id:
                changed = True
            updates.append("category_id = ?")
            params.append(new_category)
            changes["category_id"] = {"old": channel.category_id, "new": category_id}

        if position is not None:
            # The route schema bounds position to >= 0, but internal callers
            # bypass the schema; enforce the same floor at the handler so no
            # entry point can persist a negative display position. ``bool`` is
            # an int subclass and is never a legitimate position.
            if isinstance(position, bool) or not isinstance(position, int):
                raise InvalidChannelSettingError("position must be an integer")
            if position < 0:
                raise InvalidChannelSettingError("position must be >= 0")
            if position != channel.position:
                changed = True
            updates.append("position = ?")
            params.append(position)
            changes["position"] = {"old": channel.position, "new": position}

        if updates and changed:
            allowed_columns = {
                "name",
                "topic_encrypted",
                "nsfw",
                "slowmode_seconds",
                "read_receipts_enabled",
                "category_id",
                "position",
            }

            # Single atomic UPDATE: one statement assigns every changed
            # column plus updated_at, so a mid-update failure cannot leave a
            # half-written row and the write costs one round trip instead of
            # one per column. Column names come only from the allow-list
            # (values stay parameterized) and the SET clause is joined, so
            # the static SQL-guard audit keeps passing.
            set_columns = []
            set_params = []
            for update, value in zip(updates, params):
                col_name = update.split(" = ")[0]
                if col_name not in allowed_columns:
                    raise ValueError(f"Invalid column name: {col_name}")
                set_columns.append(col_name)
                set_params.append(value)
            now = self.manager._get_timestamp()
            set_columns.append("updated_at")
            set_params.append(now)
            set_clause = ", ".join(f"{col} = ?" for col in set_columns)
            query = "UPDATE srv_channels SET " + set_clause + " WHERE id = ?"

            # ``channels.manage`` is a server-scoped permission resolved from
            # cached role/permission state. The early gate above can go stale:
            # a peer revoking the grant with ``update_role`` (which takes the
            # shared 142 -> 143 advisory locks) in the check->write gap would
            # leave this UPDATE running with revoked authority. Re-run the
            # gate under the same per-server advisory lock immediately before
            # the write, exactly as ``update_server`` does for
            # ``server.manage``. Namespace 143 is the server-scoped permission
            # guard shared with update_role/update_server; gated writers take
            # only one lock, so there is no order cycle with 142 -> 143.
            is_postgres = getattr(self.db, "type", "") == "postgres"
            if is_postgres:
                self.db.begin_transaction()
                try:
                    self.db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (143, int(channel.server_id) & 0x3FFFFFFF),
                    )
                except Exception:
                    self.db.rollback()
                    raise
            try:
                if not is_postgres:
                    self.db.begin_transaction()

                self.manager.require_permission(
                    user_id, channel.server_id, "channels.manage"
                )

                self.db.execute(query, (*set_params, channel_id))

                if topic_changed:
                    # Same transaction as the UPDATE: the history entry and
                    # the stored topic can never disagree, and the per-channel
                    # prune keeps old rows bounded.
                    self._record_topic_history(channel_id, topic, user_id, now)

                self.manager._cache_invalidate(
                    self.manager._channel_cache_prefix, channel_id
                )
                self.manager._log_audit(
                    channel.server_id,
                    user_id,
                    AuditLogAction.CHANNEL_UPDATE,
                    "channel",
                    channel_id,
                    changes,
                )
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise

            invalidate_pattern(f"server_channels:*{channel.server_id}*")
            # A channel settings write also changes fields embedded in the
            # per-viewer HTTP snapshots that live outside the manager's narrow
            # ``server_channels`` tier. ``channel_api:*`` (single-channel GET,
            # 5s TTL) caches the full channel representation, including the
            # ``nsfw`` visibility flag, name and topic; ``server_channels_api:*``
            # (permission-filtered channel list, 30s TTL) caches those same
            # fields for every viewer. Both are filled behind a membership /
            # channels.view gate, and the PATCH route does not evict them. Without
            # an eviction here, a channel flipped to nsfw (or renamed or moved to
            # a different category) kept serving its pre-change body to every warm
            # viewer until TTL expiry -- a stale authorization-relevant snapshot.
            # Drop both namespaces here, at the core write boundary, so core-only
            # callers (bots, automod, admin paths) get the same fail-closed
            # eviction as HTTP callers. A miss recomputes from the authoritative
            # tables, so eviction can never widen access.
            invalidate_pattern("channel_api:*")
            invalidate_pattern("server_channels_api:*")
            result = self.manager.get_channel(channel_id, user_id)
            assert result is not None
            return result

        # No supplied setting actually differs from the stored channel.
        # A repeated settings overwrite used to rewrite the unchanged
        # row, bump updated_at, emit an audit row and invalidate every
        # server channel-list cache, forcing a full rebuild on the next
        # read. Nothing became stale, so return the row we already read.
        return channel

    def delete_channel(self, user_id: SnowflakeID, channel_id: SnowflakeID) -> bool:
        """Delete a channel."""
        channel = self.manager.get_channel(channel_id, user_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")
        # channels.manage is a SERVER-scoped permission. Resolving it with a
        # channel_id applies per-channel overrides, which would let a member
        # granted channels.manage in a single channel delete/move/edit that
        # channel or rewrite its overrides. Check it at server scope so only a
        # genuine server-wide grant (or owner/administrator) authorizes these
        # channel-management writes.
        self.manager.require_permission(user_id, channel.server_id, "channels.manage")

        now = self.manager._get_timestamp()

        # SECURITY: the channel tombstone, its permission-override cleanup and
        # the linked conversation tombstone used to be three separate
        # autocommit writes, with the latter two swallowing failures. A failed
        # override/conversation cleanup therefore left a channel tombstoned
        # while its overrides still granted access (and its messages stayed
        # readable through the orphaned conversation). Hold all three writes
        # in ONE transaction so a failure rolls the whole delete back. The
        # thread cascade below nests as a savepoint and keeps its own rollback
        # contract. DB doubles without transaction control keep the legacy
        # autocommit path.
        supports_txn = (
            hasattr(self.db, "begin_transaction")
            and hasattr(self.db, "commit")
            and hasattr(self.db, "rollback")
        )
        if supports_txn:
            self.db.begin_transaction()
        try:
            self.db.execute(
                "UPDATE srv_channels SET deleted = 1, deleted_at = ? WHERE id = ?",
                (now, channel_id),
            )
            self.db.execute(
                "DELETE FROM srv_channel_overrides WHERE channel_id = ?",
                (channel_id,),
            )
            conversation_id = getattr(channel, "conversation_id", None)
            if conversation_id:
                self.db.execute(
                    "UPDATE msg_conversations SET deleted = 1 "
                    "WHERE id = ? AND deleted = 0",
                    (conversation_id,),
                )
            if supports_txn:
                self.db.commit()
        except Exception:
            if supports_txn:
                self.db.rollback()
            raise

        # Cascade thread cleanup: every thread of this channel is
        # atomically tombstoned (links + members removed, starter linkage
        # cleared) and each deletion is announced as THREAD_DELETE so
        # gateway clients drop their panels.
        try:
            from src.core import threads as threads_mod
            from src.core.events.gateway_emit import emit_thread_delete

            for thread_id in threads_mod.delete_threads_for_channel(channel_id):
                emit_thread_delete(
                    thread_id, guild_id=channel.server_id, parent_id=channel_id
                )
        except Exception as e:
            logger.warning(f"Thread cascade skipped for channel {channel_id}: {e}")

        self.manager._cache_invalidate(self.manager._channel_cache_prefix, channel_id)
        if valkey_available():
            cache_delete(f"channel:{channel_id}")
            cache_delete(f"server_channels:{channel.server_id}")
        invalidate_pattern(f"server_channels:*{channel.server_id}*")

        self.manager._log_audit(
            channel.server_id,
            user_id,
            AuditLogAction.CHANNEL_DELETE,
            "channel",
            channel_id,
        )
        return True

    def move_channel(
        self, user_id: SnowflakeID, channel_id: SnowflakeID, position: int
    ) -> Channel:
        """Move a channel to a new position."""
        channel = self.manager.get_channel(channel_id, user_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")
        # channels.manage is a SERVER-scoped permission. Resolving it with a
        # channel_id applies per-channel overrides, which would let a member
        # granted channels.manage in a single channel delete/move/edit that
        # channel or rewrite its overrides. Check it at server scope so only a
        # genuine server-wide grant (or owner/administrator) authorizes these
        # channel-management writes.
        self.manager.require_permission(user_id, channel.server_id, "channels.manage")

        self.db.execute(
            "UPDATE srv_channels SET position = ?, updated_at = ? WHERE id = ?",
            (position, self.manager._get_timestamp(), channel_id),
        )

        self.manager._cache_invalidate(self.manager._channel_cache_prefix, channel_id)
        if valkey_available():
            cache_delete(f"channel:{channel_id}")
            cache_delete(f"server_channels:{channel.server_id}")

        result = self.manager.get_channel(channel_id, user_id)
        assert result is not None
        return result
