from typing import Optional, List

import utils.logger as logger
from src.core.security.hardening import HardeningViolation, parse_id
from ...base import SnowflakeID
from ..models import VoiceState, VoiceChannel
from ..exceptions import (
    ChannelNotFoundError,
    ChannelTypeError,
    ChannelFullError,
    UserNotInChannelError,
    UserAlreadyInChannelError,
)


from .protocol import VoiceProtocol


# A page of voice channels used to pay one ``has_permission`` (channels.view)
# per row, each expanding membership, roles and overrides. Resolve the whole
# page with bounded ``get_permissions_batch`` calls instead; chunking keeps the
# IN lists under the DB bind ceiling even for oversized pages.
_VOICE_VIEW_BATCH_CHUNK = 500


def _batch_voice_view_verdicts(servers, user_id, server_id, channel_ids):
    """Pre-resolve ``channels.view`` verdicts for a page of channel ids.

    Returns ``{channel_id: bool}`` for the strictly-parsed, de-duplicated ids
    actually requested; verdicts for ids outside that set are ignored so a
    hostile resolver cannot widen the page. A missing bulk resolver, an
    unrecognised result, or a failing resolver returns ``None`` so the caller
    keeps the original fail-closed per-row gate (also preserving authorization
    for alternate servers modules and transient store outages).
    """
    role_handler = getattr(servers, "role_handler", None)
    batch = getattr(role_handler, "get_permissions_batch", None)
    if not callable(batch):
        return None

    ordered = []
    seen = set()
    for raw in channel_ids or []:
        try:
            cid = parse_id(raw, "channel_id")
        except (HardeningViolation, TypeError, ValueError):
            continue
        if cid in seen:
            continue
        seen.add(cid)
        ordered.append(cid)

    verdicts = {}
    for start in range(0, len(ordered), _VOICE_VIEW_BATCH_CHUNK):
        chunk = ordered[start : start + _VOICE_VIEW_BATCH_CHUNK]
        try:
            resolved = batch(user_id, server_id, chunk) or {}
        except Exception as exc:
            logger.debug(f"voice view gate batch failed: {exc}")
            return None
        if not isinstance(resolved, dict):
            return None
        for raw_channel_id, perms in resolved.items():
            try:
                key = parse_id(raw_channel_id, "channel_id")
            except (HardeningViolation, TypeError, ValueError):
                continue
            if key not in seen:  # an unrequested verdict must not widen the page
                continue
            if not isinstance(perms, dict):
                continue
            verdicts[key] = bool(perms.get("channels.view", False))
    return verdicts


class ChannelOpsMixin(VoiceProtocol):
    def join_channel(self, user_id: SnowflakeID, channel_id: SnowflakeID) -> VoiceState:
        self._validate_user(user_id)

        # The pre-join membership check must be authoritative: drop any cached
        # state so a stale "not in voice" entry cannot mask an existing row.
        self._invalidate_voice_state(user_id)

        channel = self._get_server_channel(channel_id)
        if not channel:
            raise ChannelNotFoundError(f"Channel {channel_id} not found")

        if not self._is_voice_channel(channel["channel_type"]):
            raise ChannelTypeError(
                "Not a voice channel",
                expected="voice or stage",
                actual=channel["channel_type"],
            )

        server_id = channel["server_id"]

        self._require_permission(user_id, server_id, "voice.connect", channel_id)

        existing = self.get_voice_state(user_id)
        if existing:
            if existing.channel_id == channel_id:
                raise UserAlreadyInChannelError(
                    f"User {user_id} is already in channel {channel_id}",
                    channel_id=channel_id,
                )
            self.leave_channel(user_id)

        settings = self._get_channel_settings(channel_id)
        user_limit = settings.get("user_limit", 0)
        can_override_limit = False
        if user_limit > 0:
            current_count = self._get_channel_user_count(channel_id)
            if current_count >= user_limit:
                can_override_limit = self._check_permission(
                    user_id, server_id, "voice.move_members"
                )
                if not can_override_limit:
                    raise ChannelFullError(
                        f"Channel is full ({current_count}/{user_limit})",
                        limit=user_limit,
                        current=current_count,
                    )

        now = self._get_timestamp()
        suppress = channel["channel_type"] == "stage"

        # M4: the capacity check above is a fast-path hint only. Two
        # concurrent joins could both read ``count < limit`` and then both
        # INSERT, overflowing the user limit. Enforce the bound atomically:
        # the INSERT itself only proceeds when the channel still has room,
        # so the check and the write can never race apart.
        if user_limit > 0 and not can_override_limit:
            cursor = self._db.execute(
                """INSERT INTO voice_states
                   (user_id, channel_id, server_id, suppress, joined_at, last_activity)
                   SELECT ?, ?, ?, ?, ?, ?
                   WHERE (SELECT COUNT(*) FROM voice_states WHERE channel_id = ?) < ?""",
                (
                    user_id,
                    channel_id,
                    server_id,
                    1 if suppress else 0,
                    now,
                    now,
                    channel_id,
                    user_limit,
                ),
            )
            if getattr(cursor, "rowcount", 1) == 0:
                raise ChannelFullError(
                    "Channel is full", limit=user_limit, current=user_limit
                )
        else:
            self._db.execute(
                """INSERT INTO voice_states
                   (user_id, channel_id, server_id, suppress, joined_at, last_activity)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (user_id, channel_id, server_id, 1 if suppress else 0, now, now),
            )

        logger.debug(f"User {user_id} joined voice channel {channel_id}")

        self._invalidate_voice_state(user_id)
        result = self.get_voice_state(user_id)
        assert result is not None

        self._on_member_joined(user_id, channel_id)

        return result

    def leave_channel(self, user_id: SnowflakeID) -> bool:
        # Authoritative pre-check: a cached state must not decide membership
        # for a write (a user may have been moved by another process).
        self._invalidate_voice_state(user_id)
        state = self.get_voice_state(user_id)
        if not state:
            raise UserNotInChannelError(f"User {user_id} is not in a voice channel")

        channel_id = state.channel_id

        self._db.execute(
            "DELETE FROM voice_speaker_requests WHERE user_id = ?", (user_id,)
        )

        self._db.execute("DELETE FROM voice_states WHERE user_id = ?", (user_id,))
        self._invalidate_voice_state(user_id)

        logger.debug(f"User {user_id} left voice channel {channel_id}")

        self._on_member_left(user_id, channel_id)

        return True

    def move_to_channel(
        self, user_id: SnowflakeID, channel_id: SnowflakeID
    ) -> VoiceState:
        current = self.get_voice_state(user_id)
        if current:
            self.leave_channel(user_id)

        return self.join_channel(user_id, channel_id)

    def get_channel_users(self, channel_id: SnowflakeID) -> List[VoiceState]:
        rows = self._db.fetch_all(
            "SELECT * FROM voice_states WHERE channel_id = ?", (channel_id,)
        )
        return [self._row_to_voice_state(row) for row in rows]

    def get_voice_channel(
        self, channel_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[VoiceChannel]:
        channel = self._get_server_channel(channel_id)
        if not channel:
            return None

        if not self._is_voice_channel(channel["channel_type"]):
            return None

        if self._servers:
            if not self._servers.has_permission(
                user_id, channel["server_id"], "channels.view", channel_id
            ):
                return None

        settings = self._get_channel_settings(channel_id)
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM voice_states WHERE channel_id = ?",
            (channel_id,),
        )
        prefetched_counts = {channel_id: int(count_row["count"]) if count_row else 0}
        return self._row_to_voice_channel(channel, settings, prefetched_counts)

    def get_voice_channels(
        self, user_id: SnowflakeID, server_id: SnowflakeID
    ) -> List[VoiceChannel]:
        rows = self._db.fetch_all(
            """SELECT * FROM srv_channels
               WHERE server_id = ? AND channel_type IN ('voice', 'stage') AND deleted = 0
               ORDER BY position""",
            (server_id,),
        )

        # Pre-filter rows the caller can view BEFORE asking the
        # database to compute per-channel counts. The bulk COUNT is
        # scoped to the channels we will return, so we don't pay for
        # rows that the permissions filter will drop anyway.
        # SECURITY: fail CLOSED when the servers module is unwired. Without
        # it ``channels.view`` cannot be evaluated, so refuse to list any of
        # the server's voice channels instead of leaking the full roster.
        if not self._servers:
            logger.warning(
                "Servers module unavailable; refusing to list voice channels "
                f"for server {server_id}"
            )
            return []

        batch_verdicts = _batch_voice_view_verdicts(
            self._servers, user_id, server_id, [row["id"] for row in rows]
        )
        visible_rows: list = []
        for row in rows:
            if batch_verdicts is not None:
                try:
                    cid = parse_id(row["id"], "channel_id")
                except (HardeningViolation, TypeError, ValueError):
                    continue
                allowed = batch_verdicts.get(cid, False)
            else:
                allowed = self._servers.has_permission(
                    user_id, server_id, "channels.view", row["id"]
                )
            if not allowed:
                continue
            visible_rows.append(dict(row))
        if not visible_rows:
            return []

        visible_ids = [r["id"] for r in visible_rows]

        # One bulk SELECT COUNT and one bulk settings SELECT for ALL visible
        # channels — replaces the per-row COUNT and per-row settings fetch
        # that ``_row_to_voice_channel`` / ``_get_channel_settings`` would
        # otherwise fire. Net: an N-channels list query is now a constant
        # number of SELECTs (plus bounded IN chunks) instead of N+1. The
        # settings bulk helper omits no channel: rows without settings get
        # the same default dict the single-id path returns.
        prefetched_counts = (
            self._get_channel_user_counts_bulk(  # mixed in via ops mixin
                visible_ids
            )
        )
        settings_by_id = self._get_channel_settings_bulk(visible_ids)

        channels: List[VoiceChannel] = []
        for row in visible_rows:
            settings = settings_by_id[row["id"]]
            channels.append(
                self._row_to_voice_channel(row, settings, prefetched_counts)
            )

        return channels
