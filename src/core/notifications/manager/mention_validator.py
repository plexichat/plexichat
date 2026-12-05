import re
from typing import Dict, Optional, List

import utils.logger as logger

import utils.config as _mention_config

from ..models import Mention, MentionType, MentionPosition
from ..parser import parse_mentions as _parse_mentions
from src.core.base import SnowflakeID
from .helpers import (
    get_role,
    channel_exists,
    has_mention_everyone_permission,
    role_covers_all_members,
    role_covers_all_members_bulk,
)


from .protocol import NotificationProtocol


class MentionValidationMixin(NotificationProtocol):
    def parse_mentions(self, content: str) -> List[Mention]:
        return _parse_mentions(content)

    def validate_mentions(
        self,
        user_id: SnowflakeID,
        mentions: List[Mention],
        server_id: Optional[SnowflakeID] = None,
        channel_id: Optional[SnowflakeID] = None,
    ) -> List[Mention]:
        validated = []

        # Per-call memo of role rows. ``role_exists`` + ``get_role`` used to
        # issue two identical ``SELECT ... FROM srv_roles WHERE id = ?`` round
        # trips for every role mention (and re-issue both for a role mentioned
        # twice in one message). Fetch the row once per distinct role id and
        # derive existence from it. The memo is local to this one validation
        # call, holds only public server role metadata, and never crosses a
        # request or worker boundary, so it adds no cross-user leak and no
        # multi-node staleness window. Fail-closed semantics are unchanged: a
        # missing row still marks the mention invalid, and the
        # cross-server / non-mentionable checks still run against the same row.
        roles_by_id: Dict[SnowflakeID, Optional[dict]] = {}

        # Per-call memo of channel existence. Duplicate mentions of the
        # same channel used to re-issue the identical
        # ``SELECT 1 FROM srv_channels WHERE id = ?`` round trip for every
        # mention. Resolve each distinct channel once per validation call
        # and reuse the verdict. The memo holds only a public existence
        # boolean, is local to this one call, and never crosses a request
        # or worker boundary, so it adds no staleness window. Fail-closed
        # semantics are unchanged: a missing channel still marks the
        # mention invalid and the self-channel mass-mention gate still
        # runs against the same id.
        channels_exist: Dict[SnowflakeID, bool] = {}
        # Memo of the "role covers every *other* server member" verdict. The
        # mass-mention gate and the per-mention decision below must agree, so
        # the (single) anti-join query is shared through this memo.
        all_member_roles: Dict[SnowflakeID, bool] = {}

        # Per-call memo of the server-scoped ``roles.manage`` verdict. A single
        # message can name many non-mentionable roles; every one used to
        # re-issue the identical ``has_permission(user, server,
        # "roles.manage")`` call. The memo lives only for THIS validation
        # call, is keyed by the strict-int viewer id, the server scope and the
        # current RBAC epoch, and is therefore never shared across users and
        # never replayed after a role/membership revocation bumps the epoch.
        manage_roles_memo: Dict[tuple, bool] = {}

        def _strict_id(value) -> Optional[int]:
            """Coerce an id for a memo key; ``None`` means 'do not memoize'.

            Bools and non-decimal strings are rejected so a malformed id can
            never collide with a real one; the authoritative gate then runs
            on the original value with its existing strict semantics.
            """
            if value is None or isinstance(value, bool):
                return None
            if isinstance(value, int):
                return value
            if isinstance(value, str) and re.fullmatch(r"[+-]?[0-9]+", value):
                try:
                    return int(value, 10)
                except (TypeError, ValueError, OverflowError):
                    return None
            return None

        def _can_manage_roles() -> bool:
            servers = self._servers
            if not servers:
                # Unwired authority: keep the existing fail-closed outcome.
                return False
            viewer = _strict_id(user_id)
            scope = _strict_id(server_id)
            if viewer is None or scope is None:
                # No safe memo key: recompute from the source of truth.
                return bool(servers.has_permission(user_id, server_id, "roles.manage"))
            try:
                from src.core.servers.channel_access_cache import (
                    get_channel_access_cache,
                )

                epoch = get_channel_access_cache().version(scope, viewer)
            except Exception:
                # Cannot prove the current RBAC epoch: skip the memo rather
                # than risk replaying a verdict invalidated by a revocation.
                return bool(servers.has_permission(user_id, server_id, "roles.manage"))
            key = (viewer, scope, epoch)
            if key not in manage_roles_memo:
                manage_roles_memo[key] = bool(
                    servers.has_permission(user_id, server_id, "roles.manage")
                )
            return manage_roles_memo[key]

        def _role_row(role_id: SnowflakeID) -> Optional[dict]:
            if role_id not in roles_by_id:
                roles_by_id[role_id] = get_role(self._db, role_id)
            return roles_by_id[role_id]

        def _is_all_member_role(role_id: SnowflakeID) -> bool:
            if server_id is None:
                # No server scope: nothing can be proven to cover its members.
                return False
            # Serve the page-wide verdict first. The map is keyed by the same
            # strict-int id the per-role helper would have bound, so a
            # malformed id simply misses and takes the legacy path below.
            key = _strict_id(role_id)
            if key is not None and key in bulk_member_counts:
                return bulk_member_counts[key]
            if role_id not in all_member_roles:
                # Exclude the author: create_notifications always skips the
                # author when fanning a role mention out, so a role held by
                # every OTHER member pings the exact @everyone audience and
                # must clear the same gate. The author is fixed for this call,
                # so keying the memo by role id alone is sufficient.
                all_member_roles[role_id] = role_covers_all_members(
                    self._db, role_id, server_id, user_id
                )
            return all_member_roles[role_id]

        def _is_everyone_role(mention) -> bool:
            """Whether a ROLE mention is an @everyone-equivalent mass ping.

            Every member holds the default (``is_default = 1``) role, so a
            ``<@&default_role_id>`` mention fans out to the entire server.
            A non-default role assigned to every member OTHER THAN the author
            has the same fan-out: ``create_notifications`` pings all of a
            role's members except the author, exactly as it does for
            @everyone.  It must clear the same gate -- otherwise a "recreated
            everyone" role that merely omits the author evades detection by
            lacking ``is_default`` and by failing a literal all-members count.
            Restrict the verdict to a role that exists and belongs to this
            server; the role row is memoised by ``_role_row`` (the validation
            loop below needs it too), so the flag check adds no extra query.
            """
            if server_id is None or mention.mention_type != MentionType.ROLE:
                return False
            if mention.target_id is None:
                return False
            role = _role_row(mention.target_id)
            if not role or role.get("server_id") != server_id:
                return False
            return bool(
                role.get("is_default") or _is_all_member_role(mention.target_id)
            )

        # ROLE-member-count hydration N+1: a message naming N distinct roles
        # used to call ``role_covers_all_members`` once per role -- two
        # ``srv_members`` count statements each, with only the bound role id
        # changing. Resolve every distinct, strict-int role id with ONE bounded
        # pass first, keyed by the id actually counted, then reuse the verdict
        # in both the mass-mention probe below and the per-mention loop. An
        # empty map (unsupported backend / malformed data) falls back to the
        # exact per-role helper, which keeps its fail-closed verdict.
        bulk_member_counts: Dict[int, bool] = {}
        if server_id is not None:
            count_ids: List[int] = []
            count_seen = set()
            for mention in mentions:
                if mention.mention_type != MentionType.ROLE:
                    continue
                key = _strict_id(mention.target_id)
                if key is None or key in count_seen:
                    continue
                count_seen.add(key)
                count_ids.append(key)
            if count_ids:
                try:
                    bulk_member_counts = role_covers_all_members_bulk(
                        self._db, count_ids, server_id, user_id
                    )
                except Exception:
                    bulk_member_counts = {}

        # SECURITY: an explicit ``@everyone``/``@here``, a mention of the
        # CURRENT channel (``<#this-channel>``), a mention of the server's
        # default ``@everyone`` role (``<@&default_role_id>``), AND a mention of
        # any role held by every other server member all fan out to every
        # member who can view the channel (see
        # NotificationCreatorMixin.create_notifications). Each is therefore an
        # @everyone-equivalent mass ping and must clear the SAME fail-closed
        # permission gate. Compute that verdict once from the existing gate
        # (keeping a single audited call site) and apply it to all such mentions.
        # Without this, a member who lacks messages.mention_everyone can
        # mass-ping the whole channel/server by writing
        # ``<#the-channel-they-are-in>`` or ``<@&the-everyone-role>``.
        # Only messages that actually carry a mass mention pay the gate, so a
        # plain user/role/channel-link message keeps its existing query budget.
        needs_mass_mention_gate = any(
            m.mention_type in (MentionType.EVERYONE, MentionType.HERE)
            or (
                m.mention_type == MentionType.CHANNEL
                and channel_id is not None
                and m.target_id == channel_id
            )
            or _is_everyone_role(m)
            for m in mentions
        )
        mass_mention_error: Optional[str] = None
        if needs_mass_mention_gate:
            if not self._servers:
                # Server context but the servers module is not loaded: consult
                # the configurable opt-in (default FALSE). No server_id is a
                # DM, where mass mentions are always denied.
                if server_id:
                    allow_missing = False
                    try:
                        cfg = _mention_config.get("notifications", {}) or {}
                        allow_missing = bool(
                            cfg.get("allow_everyone_when_servers_missing", False)
                        )
                    except Exception:
                        allow_missing = False
                    if not allow_missing:
                        mass_mention_error = (
                            "Servers module not loaded and "
                            "notifications.allow_everyone_when_servers_missing=false; "
                            "@everyone/@here denied"
                        )
                else:
                    mass_mention_error = "Cannot use @everyone/@here in DMs"
            elif server_id and channel_id:
                if not has_mention_everyone_permission(
                    self._servers, user_id, server_id, channel_id
                ):
                    mass_mention_error = "No permission to mention everyone"
            elif server_id:
                if not self._servers.has_permission(
                    user_id, server_id, "messages.mention_everyone"
                ):
                    mass_mention_error = "No permission to mention everyone"
            else:
                mass_mention_error = "Cannot use @everyone/@here in DMs"

        # USER-mention existence N+1: validation used to call ``_user_exists``
        # once per mention (one auth/DB round trip per mentioned recipient,
        # repeated when the same user was named twice). Resolve the distinct
        # target set first, then reuse the verdict in the loop. A single
        # distinct user keeps the exact old scalar call; several are resolved
        # in one bounded batch. On any backend failure the batch resolver
        # returns None and the loop falls back to per-mention ``_user_exists``,
        # so no mention is silently accepted or dropped.
        user_targets = []
        user_targets_seen = set()
        for _m in mentions:
            if _m.mention_type != MentionType.USER or _m.target_id is None:
                continue
            if _m.target_id in user_targets_seen:
                continue
            user_targets_seen.add(_m.target_id)
            user_targets.append(_m.target_id)
        users_exist = None
        if len(user_targets) == 1:
            _uid = user_targets[0]
            users_exist = {_uid: bool(self._user_exists(_uid))}
        elif len(user_targets) > 1:
            try:
                from .helpers import users_exist_bulk

                users_exist = users_exist_bulk(
                    self._db, user_targets, getattr(self, "_auth", None)
                )
            except Exception as e:
                logger.debug(f"bulk user-existence resolution failed: {e}")
                users_exist = None

        for mention in mentions:
            m = Mention(
                mention_type=mention.mention_type,
                target_id=mention.target_id,
                raw_text=mention.raw_text,
                start_pos=mention.start_pos,
                end_pos=mention.end_pos,
                valid=True,
            )

            if mention.mention_type == MentionType.USER:
                target_id = mention.target_id
                if target_id is None:
                    m.valid = False
                    m.error = "User not found"
                else:
                    if users_exist is not None and target_id in users_exist:
                        exists = users_exist[target_id]
                    else:
                        exists = self._user_exists(target_id)
                    if not exists:
                        m.valid = False
                        m.error = "User not found"

            elif mention.mention_type == MentionType.ROLE:
                # SECURITY: roles are server-scoped. In a DM/server-less
                # context there is no server against which to resolve the
                # role, so a ``<@&role_id>`` cannot be authorized. Prior code
                # skipped every check when ``server_id`` was unset, marking
                # the mention valid; the fan-out then notified *every* member
                # of that role in whatever server it belonged to, and the
                # channel-view recipient filter is a no-op for DMs (no
                # channel id). That leaked a DM's content preview to complete
                # strangers. Fail closed: reject role mentions in DMs.
                if server_id is None:
                    m.valid = False
                    m.error = "Cannot mention roles without a server context"
                else:
                    role = (
                        _role_row(mention.target_id)
                        if mention.target_id is not None
                        else None
                    )
                    if role is None:
                        m.valid = False
                        m.error = "Role not found"
                    elif role["server_id"] != server_id:
                        m.valid = False
                        m.error = "Role not in this server"
                    elif (
                        role.get("is_default") or _is_all_member_role(role["id"])
                    ) and mass_mention_error is not None:
                        # Mentioning the default (@everyone) role -- or any
                        # role held by every OTHER member -- pings the whole
                        # server, an @everyone-equivalent mass ping. Gate it
                        # with the same fail-closed permission as
                        # @everyone/@here and a self-channel mention, even
                        # when the role is marked mentionable or the author
                        # holds roles.manage.
                        m.valid = False
                        m.error = mass_mention_error
                    elif not bool(role["mentionable"]):
                        # roles.manage is a SERVER-scoped permission. Resolving
                        # it with a channel_id applies per-channel overrides,
                        # which would let a member granted roles.manage in ONE
                        # channel bypass a role's server-wide non-mentionable
                        # setting and mass-ping that role. Check it at server
                        # scope so only a genuine server-wide grant (or
                        # owner/administrator) authorizes the bypass.
                        if not _can_manage_roles():
                            m.valid = False
                            m.error = "Role is not mentionable"

            elif mention.mention_type == MentionType.CHANNEL:
                if mention.target_id is None:
                    channel_ok = False
                else:
                    if mention.target_id not in channels_exist:
                        channels_exist[mention.target_id] = channel_exists(
                            self._db, mention.target_id
                        )
                    channel_ok = channels_exist[mention.target_id]
                if not channel_ok:
                    m.valid = False
                    m.error = "Channel not found"
                elif channel_id and mention.target_id == channel_id:
                    # Mentioning the channel the message was posted in pings
                    # every viewer -- an @everyone-equivalent mass ping. Gate
                    # it with the same permission as @everyone/@here.
                    if mass_mention_error is not None:
                        m.valid = False
                        m.error = mass_mention_error

            elif mention.mention_type in (MentionType.EVERYONE, MentionType.HERE):
                # SECURITY: the fail-closed mass-mention verdict is computed
                # once above (single audited permission-check call site).
                if mass_mention_error is not None:
                    m.valid = False
                    m.error = mass_mention_error

            validated.append(m)

        return validated

    def highlight_mentions(
        self, content: str, user_id: SnowflakeID
    ) -> List[MentionPosition]:
        mentions = self.parse_mentions(content)
        positions = []

        user_roles = set()
        rows = self._db.fetch_all(
            """SELECT mr.role_id FROM srv_member_roles mr
               JOIN srv_members m ON mr.member_id = m.id
               WHERE m.user_id = ?""",
            (user_id,),
        )
        for row in rows:
            user_roles.add(row["role_id"])

        for mention in mentions:
            is_self = False

            if mention.mention_type == MentionType.USER:
                is_self = mention.target_id == user_id
            elif mention.mention_type == MentionType.ROLE:
                is_self = mention.target_id in user_roles
            elif mention.mention_type in (MentionType.EVERYONE, MentionType.HERE):
                is_self = True

            positions.append(
                MentionPosition(
                    start_pos=mention.start_pos,
                    end_pos=mention.end_pos,
                    mention_type=mention.mention_type,
                    is_self=is_self,
                )
            )

        return positions
