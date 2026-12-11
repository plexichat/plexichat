import hashlib
import json
from typing import Optional, List, Dict, Any

import utils.logger as logger
from src.core.base import SnowflakeID
from ..models import (
    Server,
    Channel,
    ChannelCategory,
    Role,
    Member,
    ChannelOverride,
    Invite,
    Ban,
    AuditLogEntry,
    ChannelType,
    AuditLogAction,
)


def hash_invite_code(code: str) -> str:
    """SHA-256 digest stored in ``srv_invites.code``.

    Invite codes are bearer credentials. Only the one-way digest is persisted
    (the same primitive as ``src.core.auth.tokens.hash_token``), so a database
    read can never hand back a usable code. Every lookup hashes the presented
    code before touching the table; the raw value is returned only to the
    caller who just minted it or supplied it on a lookup.
    """
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _row_to_server(row: Dict[str, Any], encrypt_descriptions: bool = False) -> Server:
    """Convert database row to Server model."""
    member_count = 0
    channel_count = 0
    role_count = 0
    try:
        member_count = row["member_count"]
    except (KeyError, IndexError):
        pass
    try:
        channel_count = row["channel_count"]
    except (KeyError, IndexError):
        pass
    try:
        role_count = row["role_count"]
    except (KeyError, IndexError):
        pass

    default_channel_id = None
    try:
        default_channel_id = row["default_channel_id"]
    except (KeyError, IndexError):
        pass

    verification_level = 0
    try:
        verification_level = row["verification_level"]
    except (KeyError, IndexError):
        pass

    default_message_notifications = 0
    try:
        default_message_notifications = row["default_message_notifications"]
    except (KeyError, IndexError):
        pass

    max_reactions_per_message = 20
    try:
        max_reactions_per_message = row["max_reactions_per_message"]
    except (KeyError, IndexError):
        pass

    description = None
    if row.get("description_encrypted"):
        if encrypt_descriptions:
            from src.utils.encryption import decrypt_data

            try:
                description = decrypt_data(row["description_encrypted"])
            except Exception as e:
                logger.warning(f"Failed to decrypt server description {row['id']}: {e}")
        else:
            description = row["description_encrypted"]

    return Server(
        id=row["id"],
        name=row["name"],
        owner_id=row["owner_id"],
        description=description,
        icon_path=row["icon_url"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        member_count=member_count,
        channel_count=channel_count,
        role_count=role_count,
        default_role_id=row["default_role_id"],
        default_channel_id=default_channel_id,
        system_channel_id=row["system_channel_id"],
        verification_level=verification_level,
        default_message_notifications=default_message_notifications,
        max_reactions_per_message=max_reactions_per_message,
        deleted=bool(row["deleted"]),
        deleted_at=row["deleted_at"],
        metadata=json.loads(row["metadata"]) if row["metadata"] else None,
    )


def _server_to_dict(server: Server) -> Dict[str, Any]:
    """Convert Server model to dict for caching."""
    return {
        "id": server.id,
        "name": server.name,
        "owner_id": server.owner_id,
        "description": server.description,
        "icon_path": server.icon_path,
        "banner_path": server.banner_path,
        "created_at": server.created_at,
        "updated_at": server.updated_at,
        "member_count": server.member_count,
        "channel_count": server.channel_count,
        "role_count": server.role_count,
        "default_role_id": server.default_role_id,
        "default_channel_id": server.default_channel_id,
        "system_channel_id": server.system_channel_id,
        "verification_level": server.verification_level,
        "default_message_notifications": server.default_message_notifications,
        "max_reactions_per_message": server.max_reactions_per_message,
        "deleted": server.deleted,
        "deleted_at": server.deleted_at,
        "metadata": server.metadata,
    }


def _dict_to_server(data: Dict[str, Any]) -> Server:
    """Convert cached dict to Server model.

    The cached snapshot is peer-written: ``server:{server_id}`` is stored
    in the shared Valkey tier by whichever sibling worker resolved the
    server (the sole writer is ``_server_to_dict``) and read back here.
    The numeric identity/count/timestamp fields and the ``deleted`` flag
    were passed through verbatim, so a corrupt snapshot could hydrate a
    string/float/bool ``id`` or ``owner_id`` -- an identity the cache key
    never named, and one the strict ``type(owner_id) is int`` ownership
    gates elsewhere refuse inconsistently -- string/float counts that
    reach JSON serialization and downstream arithmetic verbatim, and a
    non-bool ``deleted`` (e.g. the string ``"false"`` is truthy). The
    legitimate writer emits plain ints and a plain bool, so require
    exactly those types here and raise; the caller treats any raise as
    a cache miss, purges the entry, and recomputes from the DB row.
    """
    if not isinstance(data, dict):
        raise ValueError("cached server is not an object")

    def _required_id(value: Any, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"cached server {field} is not a plain id")
        return value

    def _optional_id(value: Any, field: str) -> Optional[int]:
        if value is None:
            return None
        return _required_id(value, field)

    def _plain_count(value: Any, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"cached server {field} is not a plain count")
        return value

    def _optional_epoch(value: Any, field: str) -> Optional[int]:
        if value is None:
            return None
        return _plain_count(value, field)

    metadata = data.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("cached server metadata is not an object")
    deleted = data.get("deleted", False)
    if not isinstance(deleted, bool):
        raise ValueError("cached server deleted is not a plain bool")

    return Server(
        id=_required_id(data["id"], "id"),
        name=data["name"],
        owner_id=_required_id(data["owner_id"], "owner_id"),
        description=data.get("description"),
        icon_path=data.get("icon_path") or data.get("icon_url"),
        banner_path=data.get("banner_path") or data.get("banner_url"),
        created_at=_plain_count(data["created_at"], "created_at"),
        updated_at=_plain_count(data["updated_at"], "updated_at"),
        member_count=_plain_count(data.get("member_count", 0), "member_count"),
        channel_count=_plain_count(data.get("channel_count", 0), "channel_count"),
        role_count=_plain_count(data.get("role_count", 0), "role_count"),
        default_role_id=_optional_id(data.get("default_role_id"), "default_role_id"),
        default_channel_id=_optional_id(
            data.get("default_channel_id"), "default_channel_id"
        ),
        system_channel_id=_optional_id(
            data.get("system_channel_id"), "system_channel_id"
        ),
        verification_level=_plain_count(
            data.get("verification_level", 0), "verification_level"
        ),
        default_message_notifications=_plain_count(
            data.get("default_message_notifications", 0),
            "default_message_notifications",
        ),
        max_reactions_per_message=_plain_count(
            data.get("max_reactions_per_message", 20), "max_reactions_per_message"
        ),
        deleted=deleted,
        deleted_at=_optional_epoch(data.get("deleted_at"), "deleted_at"),
        metadata=metadata,
    )


def _row_to_channel(row: Dict[str, Any], encrypt_descriptions: bool = False) -> Channel:
    """Convert database row to Channel model."""
    topic = None
    if row.get("topic_encrypted"):
        if encrypt_descriptions:
            from src.utils.encryption import decrypt_data

            try:
                topic = decrypt_data(row["topic_encrypted"])
            except Exception as e:
                logger.warning(f"Failed to decrypt channel topic {row['id']}: {e}")
        else:
            topic = row["topic_encrypted"]

    return Channel(
        id=row["id"],
        server_id=row["server_id"],
        name=row["name"],
        channel_type=ChannelType(row["channel_type"]),
        category_id=row["category_id"],
        position=row["position"],
        topic=topic,
        nsfw=bool(row["nsfw"]),
        slowmode_seconds=row.get("slowmode_seconds", 0),
        read_receipts_enabled=bool(row.get("read_receipts_enabled", True)),
        conversation_id=row.get("conversation_id"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        deleted=bool(row.get("deleted", False)),
        deleted_at=row.get("deleted_at"),
        metadata=json.loads(row["metadata"]) if row.get("metadata") else None,
    )


def _row_to_category(row: Dict[str, Any]) -> ChannelCategory:
    """Convert database row to ChannelCategory model."""
    return ChannelCategory(
        id=row["id"],
        server_id=row["server_id"],
        name=row["name"],
        position=row["position"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_role(row: Dict[str, Any]) -> Role:
    """Convert database row to Role model."""
    perms = row["permissions"]
    if isinstance(perms, str):
        perms = json.loads(perms) if perms else {}

    return Role(
        id=row["id"],
        server_id=row["server_id"],
        name=row["name"],
        permissions=perms or {},
        color=row["color"],
        hoist=bool(row["hoist"]),
        mentionable=bool(row["mentionable"]),
        position=row["position"],
        is_default=bool(row.get("is_default", False)),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        deleted=bool(row.get("deleted", False)),
    )


def _row_to_member(
    row: Dict[str, Any],
    roles: Optional[List[SnowflakeID]] = None,
    username: Optional[str] = None,
    avatar_url: Optional[str] = None,
) -> Member:
    """Convert database row to Member model."""
    return Member(
        id=row["id"],
        server_id=row["server_id"],
        user_id=row["user_id"],
        nickname=row.get("nickname"),
        username=username,
        avatar_url=avatar_url,
        joined_at=row["joined_at"],
        updated_at=row.get("updated_at", row["joined_at"]),
        muted=bool(row.get("muted", False)),
        deafened=bool(row.get("deafened", False)),
        inviter_id=row.get("inviter_id"),
        timeout_until=row.get("timeout_until"),
        timeout_reason=row.get("timeout_reason"),
        is_temporary=bool(row.get("is_temporary", False)),
        roles=roles or [],
    )


def _row_to_override(row: Dict[str, Any]) -> ChannelOverride:
    """Convert database row to ChannelOverride model."""
    allow = row["allow"]
    deny = row["deny"]

    if isinstance(allow, str):
        allow = json.loads(allow) if allow else {}
    if isinstance(deny, str):
        deny = json.loads(deny) if deny else {}

    return ChannelOverride(
        id=row["id"],
        channel_id=row["channel_id"],
        target_type=row["target_type"],
        target_id=row["target_id"],
        allow=allow or {},
        deny=deny or {},
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_invite(row: Dict[str, Any]) -> Invite:
    """Convert database row to Invite model."""
    return Invite(
        id=row["id"],
        code=row["code"],
        server_id=row["server_id"],
        channel_id=row["channel_id"],
        inviter_id=row["inviter_id"],
        max_age=row["max_age"],
        max_uses=row["max_uses"],
        uses=row["uses"],
        temporary=bool(row["temporary"]),
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        revoked=bool(row["revoked"]),
    )


def _row_to_ban(row: Dict[str, Any]) -> Ban:
    """Convert database row to Ban model.

    ``reason_encrypted`` is the source of truth; the plaintext ``reason``
    column is a compatibility mirror. Decrypt with the row id the reason
    was sealed under, falling back to the mirror if decryption fails so a
    reason is never silently dropped.
    """
    reason = row.get("reason")
    if row.get("reason_encrypted"):
        try:
            from src.utils.encryption import decrypt_data

            reason = decrypt_data(row["reason_encrypted"], context=f"ban:{row['id']}")
        except Exception as e:
            logger.warning(f"Failed to decrypt ban reason for {row['id']}: {e}")
    return Ban(
        id=row["id"],
        server_id=row["server_id"],
        user_id=row["user_id"],
        banned_by=row["banned_by"],
        reason=reason,
        created_at=row["created_at"],
    )


def _row_to_audit_entry(row: Dict[str, Any]) -> AuditLogEntry:
    """Convert database row to AuditLogEntry model."""
    changes = None
    if row.get("changes_encrypted"):
        try:
            from src.utils.encryption import decrypt_data

            decrypted = decrypt_data(
                row["changes_encrypted"], context=f"audit:{row['id']}"
            )
            changes = json.loads(decrypted) if decrypted else None
        except Exception as e:
            logger.warning(f"Failed to decrypt audit log changes for {row['id']}: {e}")
    if changes is None:
        raw_changes = row.get("changes")
        if isinstance(raw_changes, str):
            try:
                changes = json.loads(raw_changes) if raw_changes else None
            except json.JSONDecodeError:
                changes = None
        else:
            changes = raw_changes

    action_val = row.get("action_type") or row.get("action")
    action_type = AuditLogAction.SERVER_UPDATE
    if action_val:
        if isinstance(action_val, str):
            action_val = action_val.lower().replace("-", "_")

        try:
            action_type = AuditLogAction(action_val)
        except (ValueError, KeyError):
            try:
                action_type = AuditLogAction[action_val.upper()]
            except (ValueError, KeyError):
                action_type = AuditLogAction.SERVER_UPDATE

    return AuditLogEntry(
        id=row["id"],
        server_id=row["server_id"],
        user_id=row["user_id"],
        action_type=action_type,
        target_type=row.get("target_type"),
        target_id=row.get("target_id"),
        changes=changes,
        reason=row.get("reason"),
        created_at=row["created_at"],
    )
