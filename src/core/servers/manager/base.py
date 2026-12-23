import secrets
from typing import Any, Dict, Iterable, List, Optional, Union

import utils.config as config
import utils.logger as logger
from src.core.base import BaseManager, SnowflakeID

from ..models import (
    Channel,
    ChannelCategory,
    Role,
    Member,
    ChannelOverride,
    Invite,
    Ban,
    ChannelType,
    AuditLogAction,
    OnboardingStepType,
    ScheduledEventType,
    ScheduledEventStatus,
    RSVPStatus,
)
from ..exceptions import (
    ServerAccessDeniedError,
    ServerNotFoundError,
    PermissionDeniedError,
    ChannelNotFoundError,
    ChannelAccessDeniedError,
    ChannelTypeError,
    CategoryNotFoundError,
    InvalidChannelNameError,
    OwnerCannotLeaveError,
    MemberExistsError,
    MemberNotFoundError,
    InviteNotFoundError,
    InviteExpiredError,
    InviteMaxUsesError,
    UserBannedError,
    BanNotFoundError,
    BanExistsError,
    RoleHierarchyError,
    RoleNotFoundError,
    RoleAccessDeniedError,
    DefaultRoleError,
    InvalidRoleNameError,
    CannotModifyOwnerError,
    ScheduledEventNotFoundError,
    ScheduledEventError,
    InvalidEventTimeError,
    TemplateNotFoundError,
    TemplateError,
    InvalidTemplateCodeError,
    WelcomeScreenNotFoundError,
    OnboardingStepNotFoundError,
    OnboardingError,
    InvalidPermissionKeyError,
    BanPurgeNotSupportedError,
)
from .converters import (
    _row_to_channel,
)

from .server_ops import ServerOpsMixin
from .channel_ops import ChannelOpsMixin
from .audit_ops import AuditOpsMixin
from .cache_ops import CacheOpsMixin
from .member_ops import MemberOpsMixin
from .permission_ops import PermissionOpsMixin
from .invite_ops import InviteOpsMixin

from ..onboarding_mixin import OnboardingMixin
from ..event_mixin import EventMixin
from ..template_mixin import TemplateMixin
from ..welcome_mixin import WelcomeMixin


class ServerManager(
    ServerOpsMixin,
    ChannelOpsMixin,
    AuditOpsMixin,
    CacheOpsMixin,
    MemberOpsMixin,
    PermissionOpsMixin,
    InviteOpsMixin,
    OnboardingMixin,
    EventMixin,
    TemplateMixin,
    WelcomeMixin,
    BaseManager,
):
    """Core server manager handling all operations."""

    ChannelType = ChannelType
    AuditLogAction = AuditLogAction
    OnboardingStepType = OnboardingStepType
    ScheduledEventType = ScheduledEventType
    ScheduledEventStatus = ScheduledEventStatus
    RSVPStatus = RSVPStatus

    ServerAccessDeniedError = ServerAccessDeniedError
    ServerNotFoundError = ServerNotFoundError
    PermissionDeniedError = PermissionDeniedError
    ChannelNotFoundError = ChannelNotFoundError
    ChannelAccessDeniedError = ChannelAccessDeniedError
    ChannelTypeError = ChannelTypeError
    CategoryNotFoundError = CategoryNotFoundError
    InvalidChannelNameError = InvalidChannelNameError
    OwnerCannotLeaveError = OwnerCannotLeaveError
    CannotModifyOwnerError = CannotModifyOwnerError
    MemberExistsError = MemberExistsError
    MemberNotFoundError = MemberNotFoundError
    InviteNotFoundError = InviteNotFoundError
    InviteExpiredError = InviteExpiredError
    InviteMaxUsesError = InviteMaxUsesError
    UserBannedError = UserBannedError
    BanNotFoundError = BanNotFoundError
    BanExistsError = BanExistsError
    RoleHierarchyError = RoleHierarchyError
    RoleNotFoundError = RoleNotFoundError
    RoleAccessDeniedError = RoleAccessDeniedError
    DefaultRoleError = DefaultRoleError
    InvalidRoleNameError = InvalidRoleNameError
    ScheduledEventNotFoundError = ScheduledEventNotFoundError
    ScheduledEventError = ScheduledEventError
    InvalidEventTimeError = InvalidEventTimeError
    TemplateNotFoundError = TemplateNotFoundError
    TemplateError = TemplateError
    InvalidTemplateCodeError = InvalidTemplateCodeError
    WelcomeScreenNotFoundError = WelcomeScreenNotFoundError
    OnboardingStepNotFoundError = OnboardingStepNotFoundError
    OnboardingError = OnboardingError
    InvalidPermissionKeyError = InvalidPermissionKeyError
    BanPurgeNotSupportedError = BanPurgeNotSupportedError

    def _get_manager(self):
        """Compatibility helper for older tests and call sites."""
        return self

    def __init__(
        self,
        db,
        auth_module=None,
        messaging_module=None,
        notifications_module=None,
        events_module=None,
    ):
        """Initialize the server manager."""
        super().__init__(db, auth_module)
        self._messaging = messaging_module
        self._config = self._load_config()

        from .onboarding_ops import OnboardingManager
        from .scheduled_event_ops import ScheduledEventManager
        from .template_ops import TemplateManager

        self._onboarding_manager = OnboardingManager(db, self)
        self._event_manager = ScheduledEventManager(
            db, self, notifications_module, events_module
        )
        self._template_manager = TemplateManager(db, self)
        self._encrypt_descriptions = config.get(
            "encryption.encrypt_descriptions", False
        )
        self._encrypt_thread_names = config.get(
            "encryption.encrypt_thread_names", False
        )
        self.instance_id = secrets.token_hex(4)

        self._cache_ttl = 60

        self._member_cache_prefix = "srv_member:"
        self._permission_cache_prefix = "srv_permission:"
        self._channel_cache_prefix = "srv_channel:"
        self._server_owner_cache_prefix = "srv_owner:"
        self._member_roles_cache_prefix = "srv_member_roles:"

        from ..handlers.audit_handler import AuditHandler
        from ..handlers.channel_handler import ChannelHandler
        from ..handlers.role_handler import RoleHandler
        from ..handlers.member_handler import MemberHandler

        self.audit_handler = AuditHandler(self)
        self.channel_handler = ChannelHandler(self)
        self.role_handler = RoleHandler(self)
        self.member_handler = MemberHandler(self)

    def _load_config(self) -> Dict[str, Any]:
        defaults = {
            "max_servers_per_user": 100,
            "max_channels_per_server": 500,
            "max_roles_per_server": 250,
            "max_members_per_server": 250000,
            "server_name_min_length": 2,
            "server_name_max_length": 100,
            "channel_name_min_length": 1,
            "channel_name_max_length": 100,
            "role_name_min_length": 1,
            "role_name_max_length": 100,
            "invite_code_length": 8,
        }

        server_config = config.get("servers", {})
        return {**defaults, **server_config}

    def _log_audit(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        action: AuditLogAction,
        target_type: Optional[str] = None,
        target_id: Optional[SnowflakeID] = None,
        changes: Optional[Dict[str, Any]] = None,
        reason: Optional[str] = None,
    ) -> None:
        """Log an audit entry."""
        self.audit_handler.log_audit(
            server_id, user_id, action, target_type, target_id, changes, reason
        )

    def _buffered_audit(self, capacity: int = 256):
        """Batch the audit writes emitted in a bulk operation into bounded flushes."""
        return self.audit_handler.buffered(capacity=capacity)

    # === Channel Operations ===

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
    ) -> Channel:
        """Create a new channel in a server."""
        return self.channel_handler.create_channel(
            user_id,
            server_id,
            name,
            channel_type,
            category_id,
            topic,
            nsfw,
            slowmode_seconds,
            read_receipts_enabled,
        )

    def create_category(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
    ) -> ChannelCategory:
        """Create a new channel category."""
        return self.channel_handler.create_category(user_id, server_id, name)

    def delete_category(self, user_id: SnowflakeID, category_id: SnowflakeID) -> bool:
        """Delete a channel category."""
        return self.channel_handler.delete_category(user_id, category_id)

    def get_channel(
        self, channel_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Channel]:
        """Get a channel by ID with caching.

        Canonical signature: ``(channel_id, user_id)`` — same order
        as the public :class:`ServersManager` exposed via
        ``src/core/servers/__init__.py`` and the channel-mixin
        convenience wrapper.  The prior ``(user_id, channel_id)``
        order was a divergence that forced every caller to use
        keyword arguments to remain order-invariant, violating
        AGENTS.md's strict-typing guidelines.  Pin it here so the
        cache key + membership filter below read the same fields
        regardless of which wrapper invokes us.
        """
        cache_key = channel_id
        cached_row = self._cache_get(self._channel_cache_prefix, cache_key)

        if cached_row is None:
            row = self._db.fetch_one(
                "SELECT * FROM srv_channels WHERE id = ? AND deleted = 0",
                (channel_id,),
            )
            if row is None:
                return None
            self._cache_set(self._channel_cache_prefix, cache_key, dict(row))
            cached_row = dict(row)
        if cached_row.get("deleted"):
            return None
        server_id = cached_row["server_id"]

        if not self._is_member(server_id, user_id):
            logger.warning(
                f"get_channel: user {user_id} is NOT a member of server {server_id}"
            )
            return None

        if not self.has_permission(user_id, server_id, "channels.view", channel_id):
            logger.warning(
                f"get_channel: user {user_id} does NOT have channels.view permission for channel {channel_id}"
            )
            return None

        return _row_to_channel(cached_row, self._encrypt_descriptions)

    def channel_row_visible(self, channel_row: Any, user_id: SnowflakeID) -> bool:
        """Visibility gate for a srv_channels row the caller already holds.

        Mirrors ``get_channel``'s membership + ``channels.view`` decision
        without its ``SELECT * FROM srv_channels WHERE id = ?`` point read. A
        caller that already resolved the authoritative row (scheduled-message
        dispatch, for example) reuses it here: the same live grant decides
        access, so a revoked view or a removed member is still denied. Rows
        are accepted as mappings or as ``(id, server_id, ...)`` tuples.
        """
        if not channel_row:
            return False
        if isinstance(channel_row, dict):
            channel_id = channel_row.get("id")
            server_id = channel_row.get("server_id")
        else:
            try:
                channel_id = channel_row[0]
                server_id = channel_row[1]
            except (IndexError, KeyError, TypeError):
                return False
        if not channel_id or not server_id:
            return False
        if not self._is_member(server_id, user_id):
            return False
        return self.has_permission(user_id, server_id, "channels.view", channel_id)

    def channel_exists(
        self, channel_id: SnowflakeID, include_deleted: bool = True
    ) -> bool:
        """Membership-AGNOSTIC existence probe.

        Returns ``True`` if a channel exists at all, regardless of
        whether the caller is a member or has any permission. Use
        this to distinguish ``404`` (channel gone) from ``403``
        (exists, caller blocked) — :meth:`get_channel` returns
        ``None`` in BOTH cases because its WHERE / membership join
        filters out non-members. Callers wire this into a cheap
        pre-check before :meth:`get_channel` so the channel API
        can return distinct status codes for the two failure
        modes the auto-loop / selftest care about.

        ``include_deleted`` defaults to ``True`` to keep the raw
        "row exists at all" semantics (a soft-deleted channel is
        still a row). Callers that use the probe to decide
        ``404``-vs-``403`` for a live resource pass ``False``: a
        tombstoned channel is gone for them, and counting the
        tombstone made a deleted channel answer ``403`` (it exists
        but you are blocked) instead of the same ``404`` as an id
        that never existed.

        Single ``SELECT 1`` query against ``srv_channels``; no
        membership or permission joins, no row hydration. Cheap
        enough to call on every PATCH / invite request without
        load concerns.
        """
        deleted_clause = "" if include_deleted else " AND deleted = 0"
        row = self._db.fetch_one(
            # ``exists`` is reserved in both SQLite and Postgres, so
            # we double-quote the alias. The cursor returns the
            # UN-quoted name ``exists`` so ``row["exists"]`` below
            # works on both backends without translation.
            "SELECT EXISTS(SELECT 1 FROM srv_channels WHERE id = ?"
            + deleted_clause
            + ') AS "exists"',
            (channel_id,),
        )
        if row is None:
            return False
        # Dict-key access is the codebase standard: ``fetch_one``
        # returns dict-style rows (consistent with ``cached_row =
        # dict(row)`` in get_channel and ``row["server_id"]``
        # string-key lookups elsewhere in this file). SQLite
        # returns 0/1 ints (``bool()`` normalises); Postgres
        # returns True/False bools (``bool()`` passes through).
        # KeyError only fires if a column-name mismatch slips
        # through (a dispatcher-level bug worth surfacing); we
        # fail closed by returning False so a missing column can
        # never silently misclassify the 404-vs-403 dual-probe.
        try:
            return bool(row["exists"])
        except KeyError:
            return False

    def get_channels_by_conversations(
        self, conversation_ids: Iterable[SnowflakeID]
    ) -> Dict[SnowflakeID, Optional[Dict[str, Any]]]:
        """Bulk form of :meth:`get_channel_by_conversation` for page reads.

        ``get_recent_chats`` gates every row through the single lookup to learn
        whether a conversation is a server channel at all, which cost two
        queries per row -- twenty for a ten-row page whose conversations were
        all DMs. This answers the whole page in one ``IN`` query with the same
        rules: ``deleted = 0``, and an exact ``conversation_id`` link wins over
        a channel whose numeric ``id`` happens to collide with the value.

        Every requested id is present in the result. ``None`` means the id is
        not backed by a server channel (a DM or group), which is what the
        single lookup reports too.
        """
        requested: List[int] = []
        seen = set()
        for value in conversation_ids or ():
            try:
                cid = int(value)
            except (TypeError, ValueError):
                continue
            if cid in seen:
                continue
            seen.add(cid)
            requested.append(cid)

        resolved: Dict[SnowflakeID, Optional[Dict[str, Any]]] = {
            cid: None for cid in requested
        }
        if not requested:
            return resolved

        # Same page bound as the participation helper: every IN clause is
        # built from at most this many ids, so a future caller cannot trip the
        # backend's parameter limit.
        chunk_size = 256
        for start in range(0, len(requested), chunk_size):
            chunk = requested[start : start + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            rows = self._db.fetch_all(
                "SELECT id, server_id, conversation_id FROM srv_channels "
                f"WHERE deleted = 0 AND (conversation_id IN ({placeholders}) "
                f"OR id IN ({placeholders}))",
                (*chunk, *chunk),
            )
            linked: Dict[int, Dict[str, Any]] = {}
            by_id: Dict[int, Dict[str, Any]] = {}
            for row in rows:
                try:
                    row_id = int(row["id"])
                except (KeyError, TypeError, ValueError):
                    continue
                info = {"id": row_id, "server_id": row["server_id"]}
                conversation_id = row["conversation_id"]
                if conversation_id is not None:
                    try:
                        linked.setdefault(int(conversation_id), info)
                    except (TypeError, ValueError):
                        pass
                by_id.setdefault(row_id, info)
            for cid in chunk:
                resolved[cid] = linked.get(cid) or by_id.get(cid)
        return resolved

    def get_channel_conversation_id(
        self, channel_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Membership-agnostic lookup of the conversation linked to a channel.

        Returns the ``conversation_id`` of the server channel, or ``None``
        when the channel does not exist (or has no linked conversation).
        No membership or permission filtering: callers use this to map a
        URL channel id onto the underlying conversation id.
        """
        row = self._db.fetch_one(
            "SELECT conversation_id FROM srv_channels WHERE id = ? AND deleted = 0",
            (channel_id,),
        )
        if row is None:
            return None
        return row["conversation_id"]

    def get_channel_by_conversation(
        self, conversation_id: SnowflakeID
    ) -> Optional[Dict[str, Any]]:
        """Membership-agnostic reverse lookup: server channel for a conversation.

        Returns ``{"id": <channel_id>, "server_id": <server_id>}`` for the
        (first, undeleted) server channel addressed by ``conversation_id``, or
        ``None`` when the value is not backed by a server channel. Used by
        messaging to resolve server-side moderation permissions.

        BOTH accepted spellings are resolved here, centrally:

        * the linked ``srv_channels.conversation_id`` (the authoritative link);
        * the channel's own ``srv_channels.id`` -- ``is_participant`` grants
          participation under that form too (``WHERE conversation_id = ? OR
          id = ?``), and ``messages_crud`` persists ``srv_channels.id`` into
          ``msg_messages.conversation_id`` when the link is missing. A gate
          that reverse-looked-up a caller-supplied id and skipped on a miss
          was therefore bypassable by passing the channel's own id.

        An exact ``conversation_id`` match is deliberately ordered FIRST
        (``ORDER BY (conversation_id = ?) DESC``). That preserves the old
        single-form result for a genuine conversation id even if a different
        channel's numeric id happens to equal it: the authoritative link wins
        the collision and the ``id`` branch only decides when nothing linked
        matched (exactly the alias case).
        """
        row = self._db.fetch_one(
            "SELECT id, server_id FROM srv_channels "
            "WHERE (conversation_id = ? OR id = ?) AND deleted = 0 "
            "ORDER BY (conversation_id = ?) DESC LIMIT 1",
            (conversation_id, conversation_id, conversation_id),
        )
        if row is None:
            return None
        return {"id": row["id"], "server_id": row["server_id"]}

    def get_channels(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_type: Optional[ChannelType] = None,
    ) -> List[Channel]:
        """Get all channels in a server."""
        return self.channel_handler.get_channels(user_id, server_id, channel_type)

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
        return self.channel_handler.update_channel(
            user_id,
            channel_id,
            name,
            topic,
            nsfw,
            slowmode_seconds,
            read_receipts_enabled,
            category_id,
            position,
        )

    def delete_channel(self, user_id: SnowflakeID, channel_id: SnowflakeID) -> bool:
        """Delete a channel."""
        return self.channel_handler.delete_channel(user_id, channel_id)

    def get_channel_topic_history(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        limit: int = 20,
    ) -> List[Any]:
        """Return recent topic changes for a channel the caller can view."""
        return self.channel_handler.get_topic_history(user_id, channel_id, limit)

    def move_channel(
        self, user_id: SnowflakeID, channel_id: SnowflakeID, position: int
    ) -> Channel:
        """Move a channel to a new position."""
        return self.channel_handler.move_channel(user_id, channel_id, position)

    # === Role Operations ===

    def create_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
        permissions: Optional[Dict[str, bool]] = None,
        color: Optional[str] = None,
        hoist: bool = False,
        mentionable: bool = False,
    ) -> Role:
        """Create a new role in a server."""
        return self.role_handler.create_role(
            user_id, server_id, name, permissions, color, hoist, mentionable
        )

    def get_role(self, role_id: SnowflakeID, user_id: SnowflakeID) -> Optional[Role]:
        """Get a role by ID."""
        return self.role_handler.get_role(role_id, user_id)

    def get_roles(self, user_id: SnowflakeID, server_id: SnowflakeID) -> List[Role]:
        """Get all roles in a server."""
        return self.role_handler.get_roles(user_id, server_id)

    def update_role(
        self,
        user_id: SnowflakeID,
        role_id: SnowflakeID,
        name: Optional[str] = None,
        permissions: Optional[Dict[str, bool]] = None,
        color: Optional[str] = None,
        hoist: Optional[bool] = None,
        mentionable: Optional[bool] = None,
        position: Optional[int] = None,
    ) -> Role:
        """Update role settings."""
        return self.role_handler.update_role(
            user_id, role_id, name, permissions, color, hoist, mentionable, position
        )

    def delete_role(self, user_id: SnowflakeID, role_id: SnowflakeID) -> bool:
        """Delete a role."""
        return self.role_handler.delete_role(user_id, role_id)

    def move_role(
        self, user_id: SnowflakeID, role_id: SnowflakeID, position: int
    ) -> Role:
        """Move a role to a new position in hierarchy."""
        return self.role_handler.move_role(user_id, role_id, position)

    # === Member Operations ===

    def add_member(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        inviter_id: Optional[SnowflakeID] = None,
    ) -> Member:
        """Add a user as a member of a server."""
        return self.member_handler.add_member(server_id, user_id, inviter_id)

    def get_member(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Member]:
        """Get a member by user ID."""
        return self.member_handler.get_member(server_id, user_id)

    def update_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        nickname: Optional[str] = None,
        muted: Optional[bool] = None,
        deafened: Optional[bool] = None,
        timeout_until: Optional[int] = None,
        timeout_reason: Optional[str] = None,
    ) -> Member:
        """Update member settings."""
        return self.member_handler.update_member(
            user_id,
            server_id,
            member_user_id,
            nickname,
            muted,
            deafened,
            timeout_until,
            timeout_reason,
        )

    def kick_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: Optional[str] = None,
    ) -> bool:
        """Kick a member from a server."""
        return self.member_handler.kick_member(
            user_id, server_id, member_user_id, reason
        )

    def ban_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: Optional[str] = None,
        delete_message_days: int = 0,
    ) -> Ban:
        """Ban a user from a server."""
        return self.member_handler.ban_member(
            user_id, server_id, member_user_id, reason, delete_message_days
        )

    def unban_member(
        self, user_id: SnowflakeID, server_id: SnowflakeID, banned_user_id: SnowflakeID
    ) -> bool:
        """Unban a user from a server."""
        return self.member_handler.unban_member(user_id, server_id, banned_user_id)

    def get_bans(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Ban]:
        """Return one bounded page of a server's bans."""
        return self.member_handler.get_bans(
            user_id, server_id, limit=limit, offset=offset
        )

    # === Role Assignment ===

    def assign_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        role_id: SnowflakeID,
    ) -> bool:
        """Assign a role to a member."""
        return self.role_handler.assign_role(
            user_id, server_id, member_user_id, role_id
        )

    def remove_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        role_id: SnowflakeID,
    ) -> bool:
        """Remove a role from a member."""
        return self.role_handler.remove_role(
            user_id, server_id, member_user_id, role_id
        )

    def get_member_roles(
        self, server_id: SnowflakeID, member_user_id: SnowflakeID
    ) -> List[Role]:
        """Get all roles assigned to a member."""
        return self.role_handler.get_member_roles(server_id, member_user_id)

    # === Permission Operations ===

    def get_channel_override(
        self,
        channel_id: SnowflakeID,
        target_type: str,
        target_id: SnowflakeID,
    ) -> Optional[ChannelOverride]:
        """Get permission override for a channel."""
        return self.role_handler.get_channel_override(
            channel_id, target_type, target_id
        )

    def set_channel_override(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        target_type: str,
        target_id: SnowflakeID,
        allow: Optional[Dict[str, bool]] = None,
        deny: Optional[Dict[str, bool]] = None,
    ) -> ChannelOverride:
        """Set permission override for a channel."""
        return self.role_handler.set_channel_override(
            user_id, channel_id, target_type, target_id, allow, deny
        )

    def delete_channel_override(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        target_type: str,
        target_id: SnowflakeID,
    ) -> bool:
        """Delete a permission override."""
        return self.role_handler.delete_channel_override(
            user_id, channel_id, target_type, target_id
        )

    # === Invite Operations ===

    def create_invite(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        max_age: int = 86400,
        max_uses: int = 0,
        temporary: bool = False,
    ) -> Invite:
        """Create an invite to a channel."""
        return self.member_handler.create_invite(
            user_id, channel_id, max_age, max_uses, temporary
        )

    def get_invite(self, code: str) -> Optional[Invite]:
        """Get an invite by code."""
        return self.member_handler.get_invite(code)

    def use_invite(self, user_id: SnowflakeID, code: str) -> Member:
        """Use an invite to join a server."""
        return self.member_handler.use_invite(user_id, code)

    def delete_invite(
        self, user_id: SnowflakeID, code: str, invite: Any = None
    ) -> bool:
        """Delete an invite, reusing ``invite`` when the caller already read it."""
        return self.member_handler.delete_invite(user_id, code, invite=invite)

    def purge_temporary_members(self, user_id: SnowflakeID) -> List[SnowflakeID]:
        """Revoke a user's temporary-invite memberships (Agent 16 F9).

        Called on the user's last connection close; memberships granted by a
        temporary invite are removed unless the member earned a role.
        """
        return self.member_handler.purge_temporary_members(user_id)
