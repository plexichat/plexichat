"""
Webhook CRUD operations.
"""

import base64
from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.security.hardening import bounded_int
from src.core.webhooks.models import Webhook, WebhookType
from src.core.webhooks.exceptions import (
    ChannelNotFoundError,
    InvalidWebhookTokenError,
    PermissionDeniedError,
    WebhookAccessDeniedError,
    WebhookLimitError,
    WebhookNotFoundError,
)
from src.utils.encryption import encrypt_data, generate_key_pair

from .base import WebhookManagerTrait


# HTTP-facing page bounds for the server webhook listing. Internal callers
# pass ``limit=None`` to keep the historical unbounded read.
_MAX_SERVER_WEBHOOKS_PAGE = 100
_MAX_SERVER_WEBHOOKS_OFFSET = 100_000


def _owner_row_is_active(owner: Any) -> bool:
    """Shared predicate for the single-row and bulk owner checks.

    ``owner`` is expected to carry ``(account_locked, deletion_status)`` in its
    first two positions (or the equivalent dict keys). A missing/unknown row
    never proves an active account.
    """
    if not owner:
        return False
    if hasattr(owner, "get"):
        locked = owner.get("account_locked")
        deletion_status = owner.get("deletion_status")
    else:
        locked = owner[0] if len(owner) > 0 else None
        deletion_status = owner[1] if len(owner) > 1 else None
    if bool(locked):
        return False
    return str(deletion_status or "active").lower() in ("active", "none", "")


def verify_webhook_owner_active(db: Any, creator_id: Any) -> None:
    """Deny a webhook whose creator account is missing, locked or deleted.

    A webhook token is a bearer credential minted by the webhook's creator.
    Verifying only the token row's hash is not enough: an admin lock/suspend
    (``account_locked = 1``) or a deletion freeze (``deletion_status`` other
    than ``active``) must retire the credential on EVERY worker. The admin
    status-toggle and deletion-freeze paths write ``auth_users`` directly and
    never touch webhook rows, so the authoritative owner state has to be
    re-read from the DB on every verification -- there is no cross-worker
    cache to invalidate. Fail closed when the owner row is missing, unreadable
    or its state is unknown, mirroring the bot-token owner check in
    ``src/core/auth/managers/session/verification.py``.
    """
    try:
        owner = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (creator_id,),
        )
    except Exception as exc:
        # A DB error must never turn into "allow": without the owner row we
        # cannot prove the creator is still entitled to use this token.
        logger.warning(f"Webhook owner state lookup failed for {creator_id}: {exc}")
        raise InvalidWebhookTokenError("Invalid webhook token") from exc

    if not _owner_row_is_active(owner):
        raise InvalidWebhookTokenError("Invalid webhook token")


def _require_webhook_mint_owner_active(db: Any, creator_id: Any) -> None:
    """Gate webhook-token minting on the creator's LIVE account state.

    ``create_webhook`` and ``regenerate_token`` perform the actual token
    writes, but gated nothing themselves about live owner state: minting
    for a locked or being-deleted creator handed that dead account a
    fresh bearer secret that stayed dormant only while the lock held and
    revived the moment an unlock cleared ``account_locked`` or a deletion
    was cancelled. Mirror the verifier (``verify_webhook_owner_active``)
    exactly -- missing, locked, or non-active creator fails closed --
    but surface the mint contract's ``PermissionDeniedError`` so callers
    keep mapping it as a permission refusal, not a token-format error.
    """
    try:
        verify_webhook_owner_active(db, creator_id)
    except InvalidWebhookTokenError as exc:
        raise PermissionDeniedError(
            "Webhook token minting is not permitted for this account",
            "webhooks.manage",
        ) from exc


def load_active_webhook_owner_ids(db: Any, creator_ids: Any) -> set:
    """Bulk counterpart of :func:`verify_webhook_owner_active`.

    Return the subset of ``creator_ids`` that are proven active right now.
    The predicate is shared with the single-row check so a batched delivery
    pass cannot be more permissive: a missing, locked or deleted owner stays
    excluded, and a DB error propagates so the caller can fall back to the
    original per-row reads (which fail closed on the same error). No state is
    cached between calls.
    """
    # PERF: ``key not in keys`` rescanned a growing list once per input id --
    # O(n**2) on a wide delivery batch even when every creator id is distinct
    # (the batch caller already passes a set). One first-position map built in
    # a single pass gives O(1) membership: the recorded index is the FIRST
    # position of a repeated key, so ``keys`` keeps the exact old first-
    # occurrence order and the 500-id chunks / IN-list params are unchanged.
    keys: List[Any] = []
    seen: Dict[Any, int] = {}
    for value in creator_ids:
        try:
            key = int(value)
        except (TypeError, ValueError):
            key = value
        try:
            is_new = key not in seen
        except TypeError:
            # Unhashable legacy ids keep the old exact-membership behaviour;
            # normal int/str ids never take this rare path.
            is_new = key not in keys
        if is_new:
            seen[key] = len(keys)
            keys.append(key)
    active = set()
    for start in range(0, len(keys), 500):
        chunk = keys[start : start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = (
            db.fetch_all(
                "SELECT account_locked, deletion_status, id FROM auth_users "
                f"WHERE id IN ({placeholders})",
                tuple(chunk),
            )
            or []
        )
        for row in rows:
            if not _owner_row_is_active(row):
                continue
            if hasattr(row, "get"):
                raw_owner_id = row.get("id")
            else:
                raw_owner_id = row[2] if len(row) > 2 else None
            try:
                owner_id = int(raw_owner_id) if raw_owner_id is not None else None
            except (TypeError, ValueError):
                owner_id = None
            if owner_id is not None:
                active.add(owner_id)
    return active


# One statement re-checks both webhook quotas at the instant of the insert. The
# old flow ran a ``SELECT COUNT(*)`` for the per-channel and per-server caps and
# only then issued a separate bare ``INSERT``; two concurrent creators could both
# read a below-cap count and both insert, pushing a channel or server past its
# webhook quota (a TOCTOU bypass). The guard subqueries see the table state
# *before* the new row exists, so exactly the callers that still fit under both
# caps get a row, and ``rowcount == 0`` is an authoritative "limit reached"
# signal. SQLite serialises this single statement with its write lock;
# PostgreSQL needs the advisory xact lock in ``create_webhook`` because READ
# COMMITTED would let two statements both see a stale count.
_ATOMIC_WEBHOOK_INSERT_SQL = """
INSERT INTO webhook_webhooks
    (id, channel_id, server_id, creator_id, name, webhook_type,
     avatar_url, token_hash, signing_key_public,
     signing_key_private_encrypted, require_signed_deliveries,
     created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM webhook_webhooks WHERE channel_id = ?) < ?
  AND (SELECT COUNT(*) FROM webhook_webhooks WHERE server_id = ?) < ?
"""


class WebhookCRUDMixin(WebhookManagerTrait):
    """Full webhook CRUD operations."""

    def create_webhook(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        name: str,
        avatar_url: Optional[str] = None,
        require_signed_deliveries: bool = False,
    ) -> Webhook:
        """Create a new webhook for a channel."""
        channel = self._get_channel(channel_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")

        server_id = channel["server_id"]

        if not self._check_manage_webhooks_permission(user_id, server_id, channel_id):
            raise PermissionDeniedError(
                "Missing permission to manage webhooks", "webhooks.manage"
            )

        name = self._validate_name(name)
        avatar_url = self._validate_avatar_url(avatar_url)

        max_per_channel = self._config.get("max_webhooks_per_channel", 10)
        channel_count = self._get_channel_webhook_count(channel_id)
        if channel_count >= max_per_channel:
            raise WebhookLimitError(
                f"Channel has reached maximum of {max_per_channel} webhooks",
                max_per_channel,
                channel_count,
            )

        max_per_server = self._config.get("max_webhooks_per_server", 50)
        server_count = self._get_server_webhook_count(server_id)
        if server_count >= max_per_server:
            raise WebhookLimitError(
                f"Server has reached maximum of {max_per_server} webhooks",
                max_per_server,
                server_count,
            )

        now = self._get_timestamp()
        webhook_id = self._generate_id()
        token_secret = self._generate_token()
        token_hash = self._hash_token(token_secret)
        full_token = self._format_webhook_token(webhook_id, token_secret)

        private_key, public_key = generate_key_pair()
        private_key_encrypted = encrypt_data(
            base64.b64encode(private_key).decode("utf-8"),
            context=f"webhook:{webhook_id}",
        )

        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERTs
        # both see a stale count. Serialise per server with an advisory xact
        # lock. Namespace 130 stays clear of the invite (1/2), emoji (100/101),
        # sticker (102) and soundboard (120) quota locks; masking to 30 bits
        # keeps the second key in signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (130, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            # SECURITY: the ``webhooks.manage`` verdict above was computed
            # BEFORE this transaction/lock. Role/permission changes
            # (``update_role``) take advisory namespaces 142/143, which are
            # NOT shared with this webhook quota lock (130), so the actor can
            # lose the grant in the check->write gap and still mint a webhook.
            # Re-derive the verdict from the authoritative permission state
            # under the held transaction, at the same server scope as the
            # early gate, and fail closed.
            if not self._check_manage_webhooks_permission(
                user_id, server_id, channel_id
            ):
                raise PermissionDeniedError(
                    "Missing permission to manage webhooks", "webhooks.manage"
                )

            # SECURITY: minting is a credential-minting write, so the
            # creator's LIVE account state gates it exactly as it gates
            # the credential in get_webhook_by_token/execute_webhook
            # (verify_webhook_owner_active). Re-read it under the held
            # transaction, immediately before the INSERT.
            _require_webhook_mint_owner_active(self._db, user_id)

            cursor = self._db.execute(
                _ATOMIC_WEBHOOK_INSERT_SQL,
                (
                    webhook_id,
                    channel_id,
                    server_id,
                    user_id,
                    name,
                    WebhookType.INCOMING.value,
                    avatar_url,
                    token_hash,
                    public_key,
                    private_key_encrypted,
                    1 if require_signed_deliveries else 0,
                    now,
                    now,
                    channel_id,
                    max_per_channel,
                    server_id,
                    max_per_server,
                ),
            )
            # rowcount 0 means a guard subquery found a quota already full at
            # insert time — a concurrent creator won the race. Roll back and
            # surface the same quota error the advisory check would have raised,
            # re-reading the real counts so the message names the full scope.
            if getattr(cursor, "rowcount", 0) == 0:
                ch_row = self._db.fetch_one(
                    "SELECT COUNT(*) as count FROM webhook_webhooks WHERE channel_id = ?",
                    (channel_id,),
                )
                ch_count = ch_row["count"] if ch_row else 0
                if ch_count >= max_per_channel:
                    raise WebhookLimitError(
                        f"Channel has reached maximum of {max_per_channel} webhooks",
                        max_per_channel,
                        ch_count,
                    )
                sv_row = self._db.fetch_one(
                    "SELECT COUNT(*) as count FROM webhook_webhooks WHERE server_id = ?",
                    (server_id,),
                )
                sv_count = sv_row["count"] if sv_row else 0
                raise WebhookLimitError(
                    f"Server has reached maximum of {max_per_server} webhooks",
                    max_per_server,
                    sv_count,
                )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        return Webhook(
            id=webhook_id,
            channel_id=channel_id,
            server_id=server_id,
            creator_id=user_id,
            name=name,
            webhook_type=WebhookType.INCOMING,
            avatar_url=avatar_url,
            token=full_token,
            signing_key_public=public_key,
            require_signed_deliveries=bool(require_signed_deliveries),
            created_at=now,
            updated_at=now,
        )

    def get_webhook(
        self, webhook_id: SnowflakeID, user_id: Optional[SnowflakeID] = None
    ) -> Optional[Webhook]:
        """Get a webhook by ID."""
        row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )

        if not row:
            return None

        if user_id is not None:
            if not self._check_manage_webhooks_permission(
                user_id, row["server_id"], row["channel_id"]
            ):
                raise WebhookAccessDeniedError("You do not have access to this webhook")

        return self._row_to_webhook(row, include_token=False)

    def get_webhook_by_token(self, token: str) -> Optional[Webhook]:
        """Get a webhook by its token (for execution)."""
        parsed = self._parse_webhook_token(token)
        if not parsed:
            raise InvalidWebhookTokenError("Invalid webhook token format")

        row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (parsed["webhook_id"],)
        )

        if not row:
            raise InvalidWebhookTokenError("Webhook not found")

        if not self._verify_token(parsed["secret"], row["token_hash"]):
            raise InvalidWebhookTokenError("Invalid webhook token")

        # A valid token hash is not sufficient: the creator's authoritative
        # account state must still permit the credential to be used.
        verify_webhook_owner_active(self._db, row["creator_id"])

        return self._row_to_webhook(row, include_token=False)

    def get_channel_webhooks(
        self, user_id: SnowflakeID, channel_id: SnowflakeID
    ) -> List[Webhook]:
        """Get all webhooks for a channel."""
        channel = self._get_channel(channel_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")

        if not self._check_manage_webhooks_permission(
            user_id, channel["server_id"], channel_id
        ):
            raise PermissionDeniedError(
                "Missing permission to view webhooks", "webhooks.manage"
            )

        rows = self._db.fetch_all(
            "SELECT * FROM webhook_webhooks WHERE channel_id = ? ORDER BY created_at",
            (channel_id,),
        )

        return [self._row_to_webhook(row, include_token=False) for row in rows]

    def get_server_webhooks(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        *,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Webhook]:
        """Get webhooks for a server, optionally as a bounded page.

        ``limit=None`` preserves the historical unbounded read for internal
        callers. HTTP callers pass a bounded ``limit``/``offset``; both are
        validated here so a direct core caller cannot smuggle a negative
        ``LIMIT`` (SQLite reads ``LIMIT -1`` as unlimited) or an oversized
        page into the query.
        """
        server = self._get_server(server_id)
        if not server:
            raise WebhookNotFoundError("Server not found")

        if not self._check_manage_webhooks_permission(user_id, server_id):
            raise PermissionDeniedError(
                "Missing permission to view webhooks", "webhooks.manage"
            )

        query = "SELECT * FROM webhook_webhooks WHERE server_id = ? ORDER BY created_at"
        params: List[Any] = [server_id]
        # Validate offset at this boundary even on the internal no-limit path:
        # an abusive value must be rejected, never silently ignored.
        bounded_offset = bounded_int(
            offset, "offset", minimum=0, maximum=_MAX_SERVER_WEBHOOKS_OFFSET
        )
        if limit is not None:
            bounded_limit = bounded_int(
                limit, "limit", minimum=1, maximum=_MAX_SERVER_WEBHOOKS_PAGE
            )
            params.extend([bounded_limit, bounded_offset])
            query += " LIMIT ? OFFSET ?"

        rows = self._db.fetch_all(query, tuple(params))

        return [self._row_to_webhook(row, include_token=False) for row in rows]

    def update_webhook(
        self,
        user_id: SnowflakeID,
        webhook_id: SnowflakeID,
        name: Optional[str] = None,
        avatar_url: Optional[str] = None,
        channel_id: Optional[SnowflakeID] = None,
        require_signed_deliveries: Optional[bool] = None,
    ) -> Webhook:
        """Update a webhook."""
        row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )

        if not row:
            raise WebhookNotFoundError("Webhook not found")

        if not self._check_manage_webhooks_permission(
            user_id, row["server_id"], row["channel_id"]
        ):
            # A refused webhook update is an authorization-boundary failure:
            # the success path writes through the forced sink, so the refusal
            # must leave the same queryable trail with one fixed reason only.
            self._audit_webhook_denial(
                user_id, "webhook.update", webhook_id, "not_allowed"
            )
            raise PermissionDeniedError(
                "Missing permission to manage webhooks", "webhooks.manage"
            )

        sets: List[str] = []
        params: List[Any] = []

        if name is not None:
            name = self._validate_name(name)
            # Only persist fields whose stored value actually changes.
            if name != row["name"]:
                sets.append("name = ?")
                params.append(name)

        if avatar_url is not None:
            if avatar_url == "":
                avatar_url = None
            else:
                avatar_url = self._validate_avatar_url(avatar_url)
            if avatar_url != row["avatar_url"]:
                sets.append(
                    "avatar_url = NULL" if avatar_url is None else "avatar_url = ?"
                )
                if avatar_url is not None:
                    params.append(avatar_url)

        if channel_id is not None and channel_id != row["channel_id"]:
            new_channel = self._get_channel(channel_id)
            if not new_channel:
                raise ChannelNotFoundError("Target channel not found")

            if new_channel["server_id"] != row["server_id"]:
                raise PermissionDeniedError("Cannot move webhook to a different server")

            if not self._check_manage_webhooks_permission(
                user_id, row["server_id"], channel_id
            ):
                self._audit_webhook_denial(
                    user_id, "webhook.update", webhook_id, "not_allowed"
                )
                raise PermissionDeniedError(
                    "Missing permission to manage webhooks in target channel",
                    "webhooks.manage",
                )

            max_per_channel = self._config.get("max_webhooks_per_channel", 10)
            channel_count = self._get_channel_webhook_count(channel_id)
            if channel_count >= max_per_channel:
                raise WebhookLimitError(
                    f"Target channel has reached maximum of {max_per_channel} webhooks",
                    max_per_channel,
                    channel_count,
                )

            sets.append("channel_id = ?")
            params.append(channel_id)

        if require_signed_deliveries is not None:
            signed = 1 if require_signed_deliveries else 0
            if signed != row["require_signed_deliveries"]:
                sets.append("require_signed_deliveries = ?")
                params.append(signed)

        # SECURITY: the ``webhooks.manage`` verdict above was computed BEFORE
        # any transaction/lock. Role/permission changes (``update_role``) take
        # advisory namespaces 142/143, which are NOT shared with the webhook
        # quota namespace 130, so a revocation can land in the check->write
        # gap and still let a de-authorized actor rewrite a webhook's delivery
        # config. Hold the same per-server advisory lock used by
        # create_webhook across an authoritative re-check and the write, and
        # fail closed on a revoked grant.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (130, int(row["server_id"]) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            if not self._check_manage_webhooks_permission(
                user_id, row["server_id"], row["channel_id"]
            ):
                self._audit_webhook_denial(
                    user_id, "webhook.update", webhook_id, "not_allowed"
                )
                raise PermissionDeniedError(
                    "Missing permission to manage webhooks", "webhooks.manage"
                )

            # No field changed: skip the identical rewrite that used to bump
            # updated_at on every no-op config save. The authoritative
            # permission re-check above still runs on this path.
            if sets:
                now = self._get_timestamp()
                sets.append("updated_at = ?")
                params.append(now)
                params.append(webhook_id)
                placeholders = ", ".join(sets)
                self._db.execute(
                    f"UPDATE webhook_webhooks SET {placeholders} WHERE id = ?",
                    tuple(params),
                )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        result = self.get_webhook(webhook_id)
        assert result is not None
        return result

    def _audit_webhook_denial(
        self,
        user_id: SnowflakeID,
        action: str,
        webhook_id: SnowflakeID,
        reason: str,
    ) -> None:
        """Record a refused webhook-management write in the admin audit sink.

        A caller who lacks ``webhooks.manage`` trying to delete a webhook is an
        authorization boundary failure worth tracing. Only a fixed, sanitized
        reason reaches the sink -- never a token, endpoint URL or permission
        map -- and a failed audit write never turns the denial into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self._db,
                user_id,
                action,
                "webhook",
                webhook_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as e:
            logger.warning(f"Failed to audit webhook denial ({action}): {e}")

    def delete_webhook(self, user_id: SnowflakeID, webhook_id: SnowflakeID) -> bool:
        """Delete a webhook."""
        row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )

        if not row:
            raise WebhookNotFoundError("Webhook not found")

        if not self._check_manage_webhooks_permission(
            user_id, row["server_id"], row["channel_id"]
        ):
            # A refused webhook deletion is a security-relevant authorization
            # boundary: record the refusal through the admin audit sink with a
            # fixed reason, never a token or permission payload.
            self._audit_webhook_denial(
                user_id, "webhook.delete", webhook_id, "not_allowed"
            )
            raise PermissionDeniedError(
                "Missing permission to manage webhooks", "webhooks.manage"
            )

        # SECURITY: revoke queued outbound deliveries for this webhook. Retry
        # rows carry the captured endpoint URL and signing headers and are
        # drained by the background worker WITHOUT re-checking that the
        # webhook still exists. Leaving them behind means a deleted (revoked)
        # webhook keeps POSTing event payloads to its old endpoint. Delete
        # every queued row so revocation also takes effect for in-flight work.
        self._db.execute(
            "DELETE FROM webhook_retry_queue WHERE webhook_id = ?", (webhook_id,)
        )

        self._db.execute(
            "DELETE FROM webhook_messages WHERE webhook_id = ?", (webhook_id,)
        )

        self._db.execute("DELETE FROM webhook_webhooks WHERE id = ?", (webhook_id,))

        return True

    def regenerate_token(
        self, user_id: SnowflakeID, webhook_id: SnowflakeID
    ) -> Webhook:
        """Regenerate a webhook's token."""
        row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )

        if not row:
            raise WebhookNotFoundError("Webhook not found")

        if not self._check_manage_webhooks_permission(
            user_id, row["server_id"], row["channel_id"]
        ):
            # Token regeneration mints a fresh credential; a refusal is a
            # credential-boundary failure and must reach the forced sink.
            self._audit_webhook_denial(
                user_id, "webhook.regenerate", webhook_id, "not_allowed"
            )
            raise PermissionDeniedError(
                "Missing permission to manage webhooks", "webhooks.manage"
            )

        # SECURITY: the ``webhooks.manage`` verdict above was computed BEFORE
        # the hash write. Role changes (``update_role``) take advisory
        # namespaces disjoint from this per-webhook lock, so the actor can
        # lose the grant in the check->write gap and still rotate the token --
        # the write invalidates the old credential and hands the caller a
        # working new one. Re-derive the verdict from authoritative permission
        # state under the held lock, immediately before the UPDATE, and fail
        # closed. Same pattern as create/update/rotate_signing_key.
        from .signature import _signature_lock_for

        with _signature_lock_for(webhook_id):
            if not self._check_manage_webhooks_permission(
                user_id, row["server_id"], row["channel_id"]
            ):
                self._audit_webhook_denial(
                    user_id, "webhook.regenerate", webhook_id, "not_allowed"
                )
                raise PermissionDeniedError(
                    "Missing permission to manage webhooks", "webhooks.manage"
                )

            # SECURITY: rotating the token is a credential-minting write,
            # so live owner state gates it exactly as it gates the minted
            # credential in the verifier (verify_webhook_owner_active on
            # the row's creator_id). Gate the creator -- whose state
            # decides whether the fresh secret can ever verify -- and the
            # acting user, under the held lock immediately before the
            # UPDATE. Without this, rotating a locked/deleting creator's
            # webhook handed that dead account a fresh bearer secret that
            # revived the moment the lockout lapsed or a deletion was
            # cancelled.
            _require_webhook_mint_owner_active(self._db, row["creator_id"])
            _require_webhook_mint_owner_active(self._db, user_id)

            now = self._get_timestamp()
            token_secret = self._generate_token()
            token_hash = self._hash_token(token_secret)
            full_token = self._format_webhook_token(webhook_id, token_secret)

            self._db.execute(
                "UPDATE webhook_webhooks SET token_hash = ?, updated_at = ? WHERE id = ?",
                (token_hash, now, webhook_id),
            )

        fresh_row = self._db.fetch_one(
            "SELECT * FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )
        webhook = self._row_to_webhook(fresh_row, include_token=False)
        webhook.token = full_token
        webhook.updated_at = now
        return webhook

    def _row_to_webhook(
        self, row: Dict[str, Any], include_token: bool = False
    ) -> Webhook:
        """Convert a database row to a Webhook object."""
        webhook_id = row["id"]

        return Webhook(
            id=webhook_id,
            channel_id=row["channel_id"],
            server_id=row["server_id"],
            creator_id=row["creator_id"],
            name=row["name"],
            webhook_type=WebhookType(row["webhook_type"]),
            avatar_url=row["avatar_url"],
            token=None,
            signing_key_public=row.get("signing_key_public"),
            signing_key_private_encrypted=row.get("signing_key_private_encrypted"),
            require_signed_deliveries=bool(row.get("require_signed_deliveries") or 0),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
