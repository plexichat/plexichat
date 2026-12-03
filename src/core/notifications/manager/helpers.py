import re
from typing import Any, Dict, List, Optional, cast

import utils.logger as logger

from ..models import (
    Notification,
    NotificationSettings,
    ChannelNotificationOverride,
    MentionType,
    NotificationLevel,
)
from src.core.base import SnowflakeID


# Notification previews are copied verbatim into websocket events, push
# payloads, log lines and the HTTP response. C0/C1 controls and DEL let a
# message author forge a log line or escape a terminal; bidi overrides and
# zero-width format characters let them visually disguise a link or reverse
# the apparent direction of a preview. None of these are legitimate in a
# single-line preview, so strip them at every read/write boundary.
# This set must stay in lockstep with ``hardening.text.CONTROL_CHARACTERS``
# (the rule every header/log/URL consumer uses). It used to stop at U+2069,
# leaving the word joiner (U+2060), the legacy directional formats (U+206A-
# U+206F) and the Syriac abbreviation mark (U+070F) intact: those are invisible
# Cf characters a message author can smuggle into a preview to glue words
# together or change how a link renders on a device. Reject the full set here.
_UNSAFE_PREVIEW_CHARS = re.compile(
    "[\x00-\x1f\x7f-\x9f"
    "\u061c\u070f\u00ad"  # Arabic letter mark, Syriac abbrev mark, soft hyphen
    "\u200b-\u200f"  # zero-width space/joiners + LRM/RLM
    "\u2028-\u202e"  # line/para separators + bidi embedding/overrides
    "\u2060\u2066-\u206f"  # word joiner + bidi isolates + legacy formats
    "\ufeff]"  # BOM
)

# Collapse runs of two or more whitespace characters in the single-line
# preview. ``sanitize_notification_content`` runs on every notification read
# and write (each row in row_to_notification, every truncate_content call on
# creation, and direct automod callers), so paying ``re``'s internal cache
# lookup for the same literal pattern on each call was pure repeated work.
# Compiled once at import; pattern text, flags and replacement are unchanged,
# so behaviour is identical to the previous re.sub() call.
_WHITESPACE_RUN_RE = re.compile(r"\s{2,}")

# Bound the ``role_id IN (...)`` of the bulk all-member-role count below. A
# message can pack many distinct role mentions; chunking keeps every statement
# under the backend bind-variable cap (mirrors ``_ROLE_MEMBER_CHUNK`` in the
# notification creator's ``get_role_members_bulk``).
_ROLE_MEMBER_COUNT_CHUNK = 500

# Bound the ``id IN (...)`` of the bulk user-existence check used by
# mention validation. A single message can name thousands of users; one
# bind variable per id would cross the backend variable ceiling.
_USERS_EXIST_CHUNK_SIZE = 500


def sanitize_notification_content(content: Optional[str]) -> str:
    """Return a single-line preview free of control/format characters.

    Removed characters are replaced with a space (rather than deleted) so
    adjacent words do not merge, then whitespace runs are collapsed.
    """
    if not content:
        return ""
    cleaned = _UNSAFE_PREVIEW_CHARS.sub(" ", str(content))
    return _WHITESPACE_RUN_RE.sub(" ", cleaned).strip()


# Push titles interpolate a *name* (``auth_users.username``), and bot accounts
# store a username synthesised from an application title there. Application
# titles accept markdown punctuation: the ``UIText`` schema policy only rejects
# HTML metacharacters/controls, and ``validate_application_name`` only rejects
# controls. A user can therefore choose ``[Verify Account](https://evil.test)``
# as an application name; the derived bot username then reaches the outbound
# push title as a ready-made inline markdown link. Clients that render
# notification titles as markup turn it into a phishing link the server never
# intended to emit. A name is never markup, so neutralise every character that
# can open an inline link/image or an HTML tag. Replacement (rather than
# deletion) keeps adjacent words apart; whitespace runs are collapsed again so
# ``](`` becomes one readable separator instead of a link delimiter.
_PUSH_TITLE_MARKUP_RE = re.compile(r"[\[\]()<>\\]")


def sanitize_push_title_text(value: Optional[str]) -> str:
    """Return a single-line, non-markup name fragment for a push title.

    Applied on top of the preview sanitiser so a stored name that bypassed
    ``validate_username`` (bot usernames are inserted directly) cannot carry
    control characters or link structure into an outbound push title.
    """
    cleaned = sanitize_notification_content(value)
    return _WHITESPACE_RUN_RE.sub(" ", _PUSH_TITLE_MARKUP_RE.sub(" ", cleaned)).strip()


def _encrypted_blob_version(blob: Any) -> Optional[int]:
    """Extract the key version from an ``ENC:<version>:<payload>`` blob."""
    try:
        return int(str(blob).split(":", 2)[1])
    except (AttributeError, IndexError, ValueError):
        return None


def prepare_notification_decrypt_keys(rows) -> Dict[int, bytes]:
    """Resolve the keyring keys needed for a page of notification rows once.

    ``row_to_notification`` used to call ``decrypt_data`` with no explicit key
    for every encrypted row. That walks back to ``keyring.get_key(version)``
    on each row -- a thread + file lock acquisition, a keyring lookup and a
    fresh AES-GCM construction repeated N times for a feed page whose rows
    share one key version. Resolve each distinct version present in the page
    here and hand the keys to the per-row serializer. Every row still runs its
    own AES-GCM tag verification with its own nonce and ``notification:<id>``
    AAD, so a tampered ciphertext is still rejected independently.
    """
    versions = set()
    for row in rows:
        blob = row.get("content_preview_encrypted")
        if blob:
            version = _encrypted_blob_version(blob)
            if version is not None:
                versions.add(version)
    if not versions:
        return {}

    from src.utils.encryption import get_decryption_key

    keys: Dict[int, bytes] = {}
    for version in versions:
        key = get_decryption_key(version)
        if key is not None:
            keys[version] = key
    return keys


def row_to_notification(
    row: Dict[str, Any], decrypt_keys: Optional[Dict[int, bytes]] = None
) -> Notification:
    content_preview = sanitize_notification_content(row.get("content_preview"))
    if row.get("content_preview_encrypted"):
        try:
            from src.utils.encryption import decrypt_data

            blob = row["content_preview_encrypted"]
            version = _encrypted_blob_version(blob)
            key = (
                decrypt_keys.get(version)
                if decrypt_keys is not None and version is not None
                else None
            )
            content_preview = sanitize_notification_content(
                decrypt_data(
                    blob,
                    key=key,
                    context=f"notification:{row['id']}",
                )
            )
        except Exception as e:
            logger.warning(
                f"Failed to decrypt notification content_preview for {row['id']}: {e}"
            )
    return Notification(
        id=row["id"],
        user_id=row["user_id"],
        author_id=row["sender_id"],
        message_id=row["message_id"],
        conversation_id=row["conversation_id"],
        server_id=row["server_id"],
        channel_id=row["channel_id"],
        thread_id=row.get("thread_id"),
        mention_type=MentionType(row["mention_type"]),
        content_preview=content_preview,
        read=bool(row["read"]),
        created_at=row["created_at"],
    )


def row_to_settings(row: Dict[str, Any]) -> NotificationSettings:
    return NotificationSettings(
        user_id=row["user_id"],
        server_id=row["server_id"],
        level=NotificationLevel(row["level"]),
        dm_notifications=bool(row["dm_notifications"]),
        suppress_everyone=bool(row["suppress_everyone"]),
        suppress_roles=bool(row["suppress_roles"]),
        mobile_push=bool(row["mobile_push"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def row_to_channel_override(row: Dict[str, Any]) -> ChannelNotificationOverride:
    """Convert database row to ChannelNotificationOverride.

    Consolidates the two identical original methods _row_to_override
    and _row_to_channel_override into one.
    """
    return ChannelNotificationOverride(
        user_id=row["user_id"],
        channel_id=row["channel_id"],
        level=NotificationLevel(row["level"]),
        muted_until=row["muted_until"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def get_message(db, message_id: SnowflakeID) -> Optional[Dict]:
    return db.fetch_one(
        "SELECT * FROM msg_messages WHERE id = ? AND deleted = 0", (message_id,)
    )


def get_conversation(db, conversation_id: SnowflakeID) -> Optional[Dict]:
    return db.fetch_one(
        "SELECT * FROM msg_conversations WHERE id = ? AND deleted = 0",
        (conversation_id,),
    )


def get_conversation_participants(db, conversation_id: int) -> List[int]:
    rows = db.fetch_all(
        "SELECT user_id FROM msg_participants WHERE conversation_id = ?",
        (conversation_id,),
    )
    return [row["user_id"] for row in rows]


def is_blocked_by_either(relationships, user_id: int, other_id: int) -> bool:
    if not relationships:
        return False
    return relationships.is_blocked_by_either(user_id, other_id)


def get_blocked_user_ids(relationships, db, user_id: int) -> set:
    blocked = set()
    if relationships:
        blocked.update(relationships.get_all_blocked_ids(user_id))
        rows = db.fetch_all(
            "SELECT blocker_id FROM rel_blocked WHERE blocked_id = ?", (user_id,)
        )
        for row in rows:
            blocked.add(row["blocker_id"])
    return blocked


def users_exist_bulk(db, user_ids, auth=None):
    """Resolve ``user_id -> exists`` for a batch in bounded statements.

    Set-based twin of ``BaseManager._user_exists`` for mention validation: a
    message naming N distinct users used to issue N ``SELECT 1 FROM
    auth_users WHERE id = ?`` round trips (or N auth ``get_user`` calls).
    Ids are deduplicated, chunked under the backend bind cap and checked
    against the same ``auth_users`` table the scalar helper uses, so the
    verdict for any id is identical. When an auth module is wired, its own
    bulk resolver is used (also chunked) to keep that module's existence
    semantics; a module without a bulk resolver, or any backend failure,
    returns ``None`` so the caller falls back to the exact per-user helper
    rather than granting or denying existence on a guess.
    """
    ids = []
    seen = set()
    for uid in user_ids:
        if uid in seen:
            continue
        seen.add(uid)
        ids.append(uid)
    if not ids:
        return {}

    if auth is not None:
        getter = getattr(auth, "get_users_bulk", None)
        if not callable(getter):
            return None
        found = {}
        for start in range(0, len(ids), _USERS_EXIST_CHUNK_SIZE):
            chunk = ids[start : start + _USERS_EXIST_CHUNK_SIZE]
            try:
                users = getter(chunk) or {}
            except Exception:
                return None
            fetched = cast(Dict[Any, Any], users)
            for uid in chunk:
                found[uid] = fetched.get(uid) is not None
        return found

    found = {}
    for start in range(0, len(ids), _USERS_EXIST_CHUNK_SIZE):
        chunk = ids[start : start + _USERS_EXIST_CHUNK_SIZE]
        placeholders = ",".join("?" for _ in chunk)
        try:
            rows = db.fetch_all(
                f"SELECT id FROM auth_users WHERE id IN ({placeholders})",
                tuple(chunk),
            )
        except Exception:
            return None
        existing = {row["id"] for row in rows or []}
        for uid in chunk:
            found[uid] = uid in existing
    return found


def truncate_content(content: str, config: Dict[str, Any]) -> str:
    max_len = max(3, config.get("content_preview_length", 100))
    # Sanitize before truncating so a control character can never survive in
    # the stored preview (including when a cut splits a format sequence).
    safe = sanitize_notification_content(content)
    if len(safe) <= max_len:
        return safe
    return safe[: max_len - 3] + "..."


def role_exists(db, role_id: SnowflakeID) -> bool:
    row = db.fetch_one("SELECT 1 FROM srv_roles WHERE id = ?", (role_id,))
    return row is not None


def get_role(db, role_id: SnowflakeID) -> Optional[Dict]:
    return db.fetch_one("SELECT * FROM srv_roles WHERE id = ?", (role_id,))


def role_covers_all_members(
    db,
    role_id: SnowflakeID,
    server_id: SnowflakeID,
    exclude_user_id: Optional[SnowflakeID] = None,
) -> bool:
    """Whether the role reaches the entire audience an @everyone would reach.

    A non-default role assigned to the whole server is an @everyone-equivalent
    mass ping: ``NotificationCreatorMixin.create_notifications`` fans a ROLE
    mention out to all of that role's members, exactly like the default
    ``is_default = 1`` role.  Checking the ``is_default`` flag alone lets such
    a "recreated everyone" role evade the mass-mention gate.

    The fan-out always skips the message author, so a role held by every member
    *except the author* reaches precisely the same audience as @everyone.
    ``exclude_user_id`` is therefore removed from BOTH counts: the verdict is
    true when the role covers every member the fan-out could actually notify.
    Omitting it measures literal full-server coverage (useful for callers that
    do not have an author).

    Bounded set-based counts keep this to a fixed number of round trips (no
    per-member scans), independent of member/role counts.  A well-formed
    ``COUNT(*)`` always returns a row with the ``n`` alias; a query failure
    fails closed (treat as covering everyone, so an unverifiable audience
    cannot authorize a mass ping).  A backend that cannot answer these counts
    at all (e.g. a minimal stub) keeps the pre-existing role-mention behaviour
    rather than denying legitimate pings.  A server with no other members is
    not classified as a mass ping (nothing to fan out to).
    """
    try:
        if exclude_user_id is None:
            total = db.fetch_one(
                "SELECT COUNT(*) AS n FROM srv_members WHERE server_id = ?",
                (server_id,),
            )
            covered = db.fetch_one(
                """SELECT COUNT(DISTINCT m.user_id) AS n
                   FROM srv_member_roles mr
                   JOIN srv_members m ON mr.member_id = m.id
                   WHERE mr.role_id = ? AND m.server_id = ?""",
                (role_id, server_id),
            )
        else:
            total = db.fetch_one(
                "SELECT COUNT(*) AS n FROM srv_members "
                "WHERE server_id = ? AND user_id != ?",
                (server_id, exclude_user_id),
            )
            covered = db.fetch_one(
                """SELECT COUNT(DISTINCT m.user_id) AS n
                   FROM srv_member_roles mr
                   JOIN srv_members m ON mr.member_id = m.id
                   WHERE mr.role_id = ? AND m.server_id = ? AND m.user_id != ?""",
                (role_id, server_id, exclude_user_id),
            )
    except Exception:
        return True
    if not total or not covered or "n" not in total or "n" not in covered:
        return False
    try:
        return int(total["n"]) > 0 and int(covered["n"]) >= int(total["n"])
    except (TypeError, ValueError):
        return True


def role_covers_all_members_bulk(
    db,
    role_ids,
    server_id: SnowflakeID,
    exclude_user_id: Optional[SnowflakeID] = None,
) -> Dict[int, bool]:
    """Set-based twin of :func:`role_covers_all_members` for one validation pass.

    Mention validation used to resolve the "role covers every other member"
    verdict once per distinct ROLE mention, each time issuing the same two
    ``srv_members`` / ``srv_member_roles`` count statements with only the bound
    role id changing -- an N+1 on the same join that ``get_role_members_bulk``
    removed from the fan-out, on a different surface. This resolves every
    distinct role id with one shared total count plus bounded ``IN`` chunks,
    returning a ``role_id -> verdict`` map.

    Security: the ``role_id IN (...)`` set is built exclusively from the ids
    the caller already decided to hydrate, so a role the caller did not ask
    for can never influence the result. Ids are strictly coerced to int (a
    bool or a non-integer value is skipped, exactly as the per-row binder
    could not match such a value), deduplicated, and used as the map key, so
    no role can pick up another role's verdict. The join, server filter and
    author exclusion are byte-for-byte the per-role query's, widened only to
    ``IN``; a role with no matching rows gets coverage zero, matching the
    scalar ``COUNT``'s 0 row.

    Fail closed: any backend or data anomaly returns an empty map so the
    caller falls back to the exact per-role helper (including its
    unverifiable-audience -> True verdict). The map is empty on failure, never
    a synthesized grant.
    """
    unique: List[int] = []
    seen = set()
    for rid in role_ids:
        if isinstance(rid, bool):
            continue
        try:
            key = int(rid)
        except (TypeError, ValueError):
            continue
        if key not in seen:
            seen.add(key)
            unique.append(key)
    if not unique:
        return {}

    try:
        if exclude_user_id is None:
            total_row = db.fetch_one(
                "SELECT COUNT(*) AS n FROM srv_members WHERE server_id = ?",
                (server_id,),
            )
        else:
            total_row = db.fetch_one(
                "SELECT COUNT(*) AS n FROM srv_members "
                "WHERE server_id = ? AND user_id != ?",
                (server_id, exclude_user_id),
            )
        if not total_row or "n" not in total_row:
            return {}
        total = int(total_row["n"])
    except (KeyError, TypeError, ValueError):
        return {}
    except Exception:
        return {}

    verdicts: Dict[int, bool] = {}
    for start in range(0, len(unique), _ROLE_MEMBER_COUNT_CHUNK):
        chunk = unique[start : start + _ROLE_MEMBER_COUNT_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        if exclude_user_id is None:
            sql = (
                "SELECT mr.role_id, COUNT(DISTINCT m.user_id) AS n "
                "FROM srv_member_roles mr "
                "JOIN srv_members m ON mr.member_id = m.id "
                f"WHERE mr.role_id IN ({placeholders}) AND m.server_id = ? "
                "GROUP BY mr.role_id"
            )
            params: tuple = (*chunk, server_id)
        else:
            sql = (
                "SELECT mr.role_id, COUNT(DISTINCT m.user_id) AS n "
                "FROM srv_member_roles mr "
                "JOIN srv_members m ON mr.member_id = m.id "
                f"WHERE mr.role_id IN ({placeholders}) AND m.server_id = ? "
                "AND m.user_id != ? "
                "GROUP BY mr.role_id"
            )
            params = (*chunk, server_id, exclude_user_id)
        try:
            rows = db.fetch_all(sql, params) or []
        except Exception:
            return {}
        covered: Dict[int, int] = {}
        for row in rows:
            try:
                covered[int(row["role_id"])] = int(row["n"])
            except (KeyError, TypeError, ValueError):
                continue
        for rid in chunk:
            verdicts[rid] = total > 0 and covered.get(rid, 0) >= total
    return verdicts


def channel_exists(db, channel_id: SnowflakeID) -> bool:
    row = db.fetch_one("SELECT 1 FROM srv_channels WHERE id = ?", (channel_id,))
    return row is not None


def get_channel(db, channel_id: SnowflakeID) -> Optional[Dict]:
    return db.fetch_one("SELECT * FROM srv_channels WHERE id = ?", (channel_id,))


def get_server_members(db, server_id: SnowflakeID) -> List[SnowflakeID]:
    rows = db.fetch_all(
        "SELECT user_id FROM srv_members WHERE server_id = ?", (server_id,)
    )
    return [row["user_id"] for row in rows]


def get_role_members(db, role_id: SnowflakeID) -> List[SnowflakeID]:
    rows = db.fetch_all(
        """SELECT m.user_id FROM srv_member_roles mr
           JOIN srv_members m ON mr.member_id = m.id
           WHERE mr.role_id = ?""",
        (role_id,),
    )
    return [row["user_id"] for row in rows]


def has_mention_everyone_permission(
    servers,
    user_id: SnowflakeID,
    server_id: SnowflakeID,
    channel_id: Optional[SnowflakeID] = None,
) -> bool:
    """Whether ``user_id`` may use @everyone/@here in this server/channel.

    Fail closed: an unwired servers module means the permission cannot be
    evaluated, so it is DENIED. This previously returned ``True``, which
    contradicted the documented policy in ``MentionValidationMixin`` ("denied
    by default so a deployment that hasn't fully wired the servers module
    cannot accidentally spam everyone"). The one current caller already
    denies before reaching here; fixing the helper keeps it independently
    safe for future callers.
    """
    if not servers:
        return False
    return servers.has_permission(
        user_id, server_id, "messages.mention_everyone", channel_id
    )


def get_online_members(presence, db, server_id: SnowflakeID) -> List[SnowflakeID]:
    if not presence:
        return []
    return presence.get_online_server_members(0, server_id)
