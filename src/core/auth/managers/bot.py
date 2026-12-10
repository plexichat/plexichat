from typing import Any, Optional, Dict, List

import utils.logger as logger
from src.core.database import invalidate_pattern
from ..gateway_revocation import close_user_gateway_connections

from ..exceptions import (
    UserNotFoundError,
    PermissionDeniedError,
    UserExistsError,
    BotLimitExceededError,
    AuthError,
)
from ..models import AuditEventType, Bot
from ..permissions import (
    DEFAULT_BOT_PERMISSIONS,
    permissions_to_json,
    permissions_from_json,
    has_permission,
    validate_permissions,
)
from ..tokens import create_bot_token


from .protocol import AuthManagerProtocol


def _is_genuine_bot_owner(owner_id: Any, user_id: Any) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves owner.

    ``regenerate_bot_token`` / ``update_bot_permissions`` / ``delete_bot`` used
    a loose ``int(bot_row["owner_id"]) != int(owner_id)`` comparison against the
    authoritative ``auth_bots.owner_id`` column. A malformed-but-coercible value
    there (a float id such as ``100.0``, ``True``, or numeric text like
    ``"100"``) coerces to a non-owner's integer id, so a stranger is treated as
    the bot owner and may rotate the bot's token, rewrite its permission map, or
    delete the bot. Require a genuine integer from the row and fail closed
    otherwise. ``type()`` (not ``isinstance``) also rejects ``bool``, which is
    an ``int`` subclass.
    """
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


class BotMixin(AuthManagerProtocol):
    def _close_revoked_bot_gateway_connections(self, bot_id: int, reason: str) -> None:
        """Drop the revoked bot's already-authenticated gateway sockets.

        The gateway authenticates a WebSocket only at IDENTIFY/RESUME and binds
        bot tokens to the bot's own account id (``auth_bots.id``). Invalidating
        ``token_verify:*`` stops a NEW identify/resume, but an already-open
        socket stays authenticated and usable until the server closes it. Close
        worker-local sockets and publish the cross-worker ``session_revoked``
        alert so every worker drops its own copy. Best-effort and non-raising:
        the credential write has already committed.
        """
        try:
            from src.core.events.gateway_emit import emit_security_alert

            emit_security_alert(int(bot_id), "session_revoked")
        except Exception as exc:  # pragma: no cover - best effort
            logger.debug(f"bot socket revocation alert not emitted: {exc}")
        close_user_gateway_connections(int(bot_id), reason)

    def create_bot(
        self,
        owner_id: int,
        username: str,
        display_name: str,
        permissions: Optional[Dict[str, bool]] = None,
    ) -> Bot:
        owner_row = self._db.fetch_one(
            "SELECT permissions, account_locked, deletion_status "
            "FROM auth_users WHERE id = ?",
            (owner_id,),
        )
        if not owner_row:
            raise UserNotFoundError("User not found")
        # SECURITY: minting a bot is a credential-minting write (a fresh
        # long-lived bearer secret), so the owner's LIVE account state must
        # gate it exactly as it gates the credential in _verify_bot_token
        # and as regenerate_bot_token already does for rotation. A lockout /
        # status-disable sets ``account_locked = 1`` and a deletion schedule
        # sets a non-active ``deletion_status`` without touching
        # ``auth_bots``, so the permission row alone cannot express a
        # suspended/being-deleted owner. Without this gate, creating a bot
        # for a locked/deleting owner handed that dead account a fresh,
        # valid bearer secret -- one that revives the moment a lockout
        # lapses or a deletion is cancelled. Fail closed (missing keys on
        # test doubles keep their historical result, as in
        # regenerate_bot_token) and audit through the encrypted sink with a
        # fixed reason; no username or permission map reaches the sink.
        if bool(owner_row.get("account_locked")) or str(
            owner_row.get("deletion_status") or "active"
        ).lower() not in ("active", "none", ""):
            self._log_audit(
                AuditEventType.BOT_CREATED,
                owner_id,
                False,
                details={"reason": "owner_inactive"},
            )
            raise PermissionDeniedError(
                "Bot creation is not permitted for this account"
            )
        owner_perms = permissions_from_json(owner_row["permissions"])
        if not has_permission(owner_perms, "bots.create"):
            # Minting a bot issues a long-lived credential that can act on
            # the owner's behalf, so refusing a caller without the base
            # ``bots.create`` right is a security-relevant boundary failure.
            # Record it through the encrypted audit sink with a fixed reason:
            # no username, requested permission map or token reaches the sink.
            self._log_audit(
                AuditEventType.BOT_CREATED,
                owner_id,
                False,
                details={"reason": "missing_bots_create_permission"},
            )
            raise PermissionDeniedError("Missing required permission: bots.create")

        # Registration and the ``idx_auth_users_username_lower`` unique index
        # admit exactly one principal per LOWER(username), and the login paths
        # fold leading/trailing whitespace into that principal. Canonicalize
        # the collision probe the same way so a case- or whitespace-variant
        # spelling resolves to that same account. Without this it slips past a
        # case-sensitive check and either collides with the unique index
        # (unhandled IntegrityError -> 500 / account-existence oracle against
        # the clean 409 for an exact spelling) or mints a second addressable
        # spelling of an existing principal.
        principal = username.strip() if isinstance(username, str) else username
        if self._db.fetch_one(
            "SELECT 1 FROM auth_users WHERE LOWER(username) = LOWER(?)", (principal,)
        ):
            raise UserExistsError("Bot creation failed")
        if self._db.fetch_one(
            "SELECT 1 FROM auth_bots WHERE LOWER(username) = LOWER(?)", (principal,)
        ):
            raise UserExistsError("Bot creation failed")

        bot_config = self._config.get("accounts", {})
        max_bots = bot_config.get("max_bots_per_user", 5)
        # Only the number of bots matters here. The old check called
        # get_user_bots(), which materialized one full Bot object per row
        # (decrypted display name, parsed permissions) solely to run len().
        # Resolve the same predicate as one bounded scalar aggregate so a
        # user with many bots still crosses only a single row boundary.
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) AS count FROM auth_bots WHERE owner_id = ?",
            (owner_id,),
        )
        current_count = int(count_row["count"]) if count_row else 0
        if current_count >= max_bots:
            raise BotLimitExceededError(f"User has reached the bot limit of {max_bots}")

        requested_perms = (
            permissions if permissions is not None else DEFAULT_BOT_PERMISSIONS.copy()
        )
        valid, issues = validate_permissions(requested_perms, is_bot=True)
        if not valid:
            raise AuthError(f"Invalid permissions: {issues}")

        for permission, allowed in requested_perms.items():
            if allowed and not has_permission(owner_perms, permission):
                raise PermissionDeniedError(
                    f"Cannot grant bot permission not held by owner: {permission}"
                )

        if requested_perms.get("bots.create"):
            raise PermissionDeniedError("Bots cannot have the 'bots.create' permission")

        bot_id = self._generate_id()
        token, token_hash = create_bot_token(bot_id)
        perms = requested_perms
        now = self._get_timestamp()

        self._db.begin_transaction()
        try:
            # SECURITY: the ``bots.create`` verdict and the delegation
            # ceiling were derived BEFORE this transaction, across the
            # username/quota probes and validation. A permission revocation
            # can land in that gap and still mint a long-lived bot
            # credential. Re-derive the owner authority from the table under
            # the held transaction and fail closed.
            fresh_owner_row = self._db.fetch_one(
                "SELECT permissions, account_locked, deletion_status "
                "FROM auth_users WHERE id = ?",
                (owner_id,),
            )
            # Same live owner-state gate, re-derived under the held
            # transaction: a lockout/deletion landing between the initial
            # check and this insert must not still mint the credential.
            if (
                not fresh_owner_row
                or bool(fresh_owner_row.get("account_locked"))
                or str(fresh_owner_row.get("deletion_status") or "active").lower()
                not in ("active", "none", "")
            ):
                raise PermissionDeniedError(
                    "Bot creation is not permitted for this account"
                )
            fresh_owner_perms = (
                permissions_from_json(fresh_owner_row["permissions"])
                if fresh_owner_row
                else {}
            )
            if not has_permission(fresh_owner_perms, "bots.create"):
                raise PermissionDeniedError("Missing required permission: bots.create")
            for permission, allowed in requested_perms.items():
                if allowed and not has_permission(fresh_owner_perms, permission):
                    raise PermissionDeniedError(
                        f"Cannot grant bot permission not held by owner: {permission}"
                    )
            self._db.execute(
                "INSERT INTO auth_users (id, account_type, username, password_hash, permissions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    bot_id,
                    "bot",
                    principal,
                    "!",
                    permissions_to_json(perms),
                    now,
                    now,
                ),
            )

            self._db.execute(
                "INSERT INTO auth_bots (id, owner_id, username, display_name, display_name_encrypted, token_hash, permissions, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    bot_id,
                    owner_id,
                    principal,
                    display_name,
                    self.crypto.encrypt_data(display_name, context=f"bot:{bot_id}"),
                    token_hash,
                    permissions_to_json(perms),
                    now,
                ),
            )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        # Audit the delegation write without recording the token or the raw
        # permission map: details go through the encrypted audit sink only.
        self._log_audit(AuditEventType.BOT_CREATED, owner_id, True)
        return Bot(
            id=bot_id,
            owner_id=owner_id,
            username=principal,
            display_name=display_name,
            permissions=perms.copy(),
            created_at=self._get_timestamp(),
            token=token,
        )

    def get_bot(self, bot_id: int) -> Optional[Bot]:
        row = self._db.fetch_one("SELECT * FROM auth_bots WHERE id = ?", (bot_id,))
        if not row:
            return None
        display_name = self._read_bot_display_name(row)
        return Bot(
            id=row["id"],
            owner_id=row["owner_id"],
            username=row["username"],
            display_name=display_name,
            permissions=permissions_from_json(row["permissions"]),
            created_at=row["created_at"],
            disabled=bool(row["disabled"]),
        )

    def get_user_bots(self, owner_id: int) -> List[Bot]:
        rows = self._db.fetch_all(
            "SELECT * FROM auth_bots WHERE owner_id = ?", (owner_id,)
        )
        return [
            Bot(
                id=r["id"],
                display_name=self._read_bot_display_name(r),
                owner_id=r["owner_id"],
                username=r["username"],
                permissions=permissions_from_json(r["permissions"]),
                created_at=r["created_at"],
                disabled=bool(r["disabled"]),
            )
            for r in rows
        ]

    def regenerate_bot_token(self, owner_id: int, bot_id: int) -> str:
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            # Rotating another user's bot token is a credential-boundary
            # failure: record the refusal through the encrypted audit sink
            # with a fixed reason, never a token or permission payload.
            self._log_audit(
                AuditEventType.BOT_TOKEN_REGENERATED,
                owner_id,
                False,
                details={"bot_id": str(bot_id), "reason": "not_owner"},
            )
            raise PermissionDeniedError("Bot not found or not owned by you")
        # SECURITY: minting a fresh bot token is a credential-minting write,
        # so the owner's LIVE account state must gate it exactly as it gates
        # the credential itself in _verify_bot_token. A failed-login lockout
        # sets ``account_locked = 1`` and a deletion schedule sets a
        # non-active ``deletion_status`` WITHOUT touching ``auth_bots``, so
        # the bot row alone cannot express a suspended/being-deleted owner.
        # Without this gate, rotating a locked/deleting owner's bot handed
        # that dead account a fresh, valid bearer secret -- one that revives
        # the moment a lockout lapses or a deletion is cancelled. Re-read the
        # authoritative owner row and fail closed on a missing, locked, or
        # non-active owner (the same verdict _verify_bot_token applies).
        # Test doubles that do not project the state columns simply have no
        # ``account_locked``/``deletion_status`` keys and keep their
        # historical result -- exactly as refresh_session treats them.
        owner_row = self._db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (owner_id,),
        )
        owner_inactive = (
            not owner_row
            or bool(owner_row.get("account_locked"))
            or str(owner_row.get("deletion_status") or "active").lower()
            not in ("active", "none", "")
        )
        if owner_inactive:
            self._log_audit(
                AuditEventType.BOT_TOKEN_REGENERATED,
                owner_id,
                False,
                details={"bot_id": str(bot_id), "reason": "owner_inactive"},
            )
            raise PermissionDeniedError("Bot not found or not owned by you")
        token, token_hash = create_bot_token(bot_id)
        # SECURITY: a bot token is rotated precisely because the old one may
        # be compromised. The OAuth grants and unspent authorization codes
        # minted for the application this bot backs are paired credentials:
        # verify_access_token()/refresh_token() validate only the token row,
        # never the bot's token_hash. Leaving those rows live lets a holder of
        # a pre-rotation grant -- or a pre-rotation code that mints a BRAND NEW
        # grant -- keep acting as the authorizing user after the rotated bot
        # token dies. Mirror disable_bot/delete_bot: retire both credential
        # types in the SAME transaction as the hash write, so a failure rolls
        # the whole rotation back instead of leaving a rotated token with live
        # derived grants.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            cursor = self._db.execute(
                "UPDATE auth_bots SET token_hash = ? WHERE id = ? AND owner_id = ?",
                (token_hash, bot_id, owner_id),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                raise PermissionDeniedError("Bot not found or not owned by you")
            app_rows = self._db.fetch_all(
                "SELECT id FROM app_applications WHERE bot_id = ?", (bot_id,)
            )
            app_ids = []
            for row in app_rows or []:
                try:
                    app_ids.append(int(row["id"] if isinstance(row, dict) else row[0]))
                except (KeyError, TypeError, ValueError, IndexError):
                    continue
            for app_id in app_ids:
                self._db.execute(
                    "UPDATE app_oauth_tokens SET revoked = 1 "
                    "WHERE application_id = ? AND revoked = 0",
                    (app_id,),
                )
                self._db.execute(
                    "UPDATE app_oauth_codes SET used = 1 "
                    "WHERE application_id = ? AND used = 0",
                    (app_id,),
                )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "bot token rotation rollback failed for bot %s: %s",
                        bot_id,
                        rb_exc,
                    )
            raise
        # The rotated-away token stays usable while its old ``TokenInfo``
        # lingers in the verify cache. Drop it AFTER the commit so a concurrent
        # verification cannot re-cache the pre-rotation bot row.
        invalidate_pattern("token_verify:*")
        self._close_revoked_bot_gateway_connections(bot_id, "Bot token revoked")
        self._log_audit(AuditEventType.BOT_TOKEN_REGENERATED, owner_id, True)
        return token

    def update_bot_permissions(
        self, owner_id: int, bot_id: int, permissions: Dict[str, bool]
    ) -> Bot:
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            raise PermissionDeniedError("Bot not found or not owned by you")
        valid, issues = validate_permissions(permissions, is_bot=True)
        if not valid:
            raise AuthError(f"Invalid permissions: {issues}")
        # A bot may never be granted a permission its owner does not hold.
        # ``create_bot`` enforces this delegation rule, but this update path
        # used to validate only the *shape* of the map (known scopes, no bot
        # restrictions) and then write it verbatim. Bot tokens carry their
        # stored ``auth_bots.permissions`` verbatim into every ``TokenInfo``,
        # so a user with the default ``bots.create``/``bots.manage`` rights
        # could escalate their bot to scopes they themselves lack — e.g.
        # ``moderation.ban``, ``messages.delete_others`` or ``channels.manage``.
        # Apply the same subset check as creation and fail closed when the
        # owner row cannot be read.
        owner_row = self._db.fetch_one(
            "SELECT permissions FROM auth_users WHERE id = ?", (owner_id,)
        )
        if not owner_row:
            raise PermissionDeniedError("Owner not found")
        owner_perms = permissions_from_json(owner_row["permissions"])
        for permission, allowed in permissions.items():
            if allowed and not has_permission(owner_perms, permission):
                # A bot privilege-escalation attempt is a security-relevant
                # write that must be traceable even though it is refused:
                # record the denial through the encrypted audit sink with a
                # fixed reason, never the requested permission names or the
                # bot token.
                self._log_audit(
                    AuditEventType.PERMISSIONS_CHANGED,
                    owner_id,
                    False,
                    details={
                        "bot_id": str(bot_id),
                        "reason": "permission_not_held_by_owner",
                    },
                )
                raise PermissionDeniedError(
                    f"Cannot grant bot permission not held by owner: {permission}"
                )
        cursor = self._db.execute(
            "UPDATE auth_bots SET permissions = ? WHERE id = ? AND owner_id = ?",
            (permissions_to_json(permissions), bot_id, owner_id),
        )
        if cursor.rowcount == 0:
            raise PermissionDeniedError("Bot not found or not owned by you")
        # A permission revocation must take effect on the very next request:
        # the cached ``TokenInfo`` carries the bot's whole permission map.
        invalidate_pattern("token_verify:*")
        self._log_audit(AuditEventType.PERMISSIONS_CHANGED, owner_id, True)
        bot = self.get_bot(bot_id)
        if not bot:
            raise PermissionDeniedError("Bot not found or not owned by you")
        return bot

    def disable_bot(self, owner_id: int, bot_id: int) -> bool:
        # Owner-only mutation: gate on the authoritative row with the same
        # genuine-integer check the sibling owner operations use. A bare SQL
        # ``owner_id = ?`` comparison lets a malformed-but-coercible stored
        # owner id (``100.0``, ``True``, ``"100"``) coerce to a stranger's id
        # and hand them the ability to kill this bot's token.
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            raise PermissionDeniedError("Bot not found or not owned by you")
        # SECURITY: a disabled bot still backs its application, and OAuth
        # access/refresh tokens are validated only against the token row and
        # the authorizing user's state -- never against the application's bot.
        # Retire every grant/code minted for that application in the SAME
        # transition as the disable, mirroring delete_bot: otherwise a holder
        # of a token issued while the bot was alive keeps acting as the user
        # after the bot is disabled. All writes are one transaction so a
        # failure rolls the disable back instead of leaving a disabled bot
        # with live grants.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            cursor = self._db.execute(
                "UPDATE auth_bots SET disabled = 1 WHERE id = ? AND owner_id = ?",
                (bot_id, owner_id),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                raise PermissionDeniedError("Bot not found or not owned by you")
            app_rows = self._db.fetch_all(
                "SELECT id FROM app_applications WHERE bot_id = ?", (bot_id,)
            )
            app_ids = []
            for row in app_rows or []:
                try:
                    app_ids.append(int(row["id"] if isinstance(row, dict) else row[0]))
                except (KeyError, TypeError, ValueError, IndexError):
                    continue
            for app_id in app_ids:
                self._db.execute(
                    "UPDATE app_oauth_tokens SET revoked = 1 "
                    "WHERE application_id = ? AND revoked = 0",
                    (app_id,),
                )
                self._db.execute(
                    "UPDATE app_oauth_codes SET used = 1 "
                    "WHERE application_id = ? AND used = 0",
                    (app_id,),
                )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "bot disable rollback failed for bot %s: %s", bot_id, rb_exc
                    )
            raise
        # _verify_bot_token rejects disabled bots at the DB layer, but a cached
        # TokenInfo would keep the disabled bot authenticating until TTL expiry.
        invalidate_pattern("token_verify:*")
        self._log_audit(
            AuditEventType.SECURITY_SETTINGS_UPDATED,
            owner_id,
            True,
            details={"bot_id": str(bot_id), "action": "disabled"},
        )
        self._close_revoked_bot_gateway_connections(bot_id, "Bot disabled")
        return True

    def enable_bot(self, owner_id: int, bot_id: int) -> bool:
        # Mirror of ``disable_bot``: re-enabling a bot revives its token, so
        # the same genuine-owner gate applies before the write.
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            raise PermissionDeniedError("Bot not found or not owned by you")
        cursor = self._db.execute(
            "UPDATE auth_bots SET disabled = 0 WHERE id = ? AND owner_id = ?",
            (bot_id, owner_id),
        )
        if cursor.rowcount == 0:
            raise PermissionDeniedError("Bot not found or not owned by you")
        invalidate_pattern("token_verify:*")
        self._log_audit(
            AuditEventType.SECURITY_SETTINGS_UPDATED,
            owner_id,
            True,
            details={"bot_id": str(bot_id), "action": "enabled"},
        )
        return True

    def delete_bot(self, owner_id: int, bot_id: int) -> bool:
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            # A cross-owner bot deletion is a security-relevant boundary
            # failure: record the refusal through the encrypted audit sink
            # with a fixed reason, never a token or permission payload.
            self._log_audit(
                AuditEventType.BOT_DELETED,
                owner_id,
                False,
                details={"bot_id": str(bot_id), "reason": "not_owner"},
            )
            raise PermissionDeniedError("Bot not found or not owned by you")
        # SECURITY: an application's OAuth grants are derived artifacts of the
        # bot that backs it. Deleting the bot must retire every access/refresh
        # grant and pending authorization code minted for that application.
        # verify_access_token()/refresh_token() validate only the token row,
        # never bot existence, so leaving those rows live lets a holder of a
        # token issued while the bot was alive keep acting as the authorizing
        # user after the bot is gone. app_applications.bot_id is ON DELETE SET
        # NULL, so the owning application ids must be captured BEFORE the bot
        # row is removed. The delete and both revokes land in one transaction:
        # a failure anywhere rolls the whole deletion back instead of leaving
        # a deleted bot with live grants (or revoked grants for a live bot).
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            app_rows = self._db.fetch_all(
                "SELECT id FROM app_applications WHERE bot_id = ?", (bot_id,)
            )
            app_ids = []
            for row in app_rows or []:
                try:
                    app_ids.append(int(row["id"] if isinstance(row, dict) else row[0]))
                except (KeyError, TypeError, ValueError, IndexError):
                    continue
            cursor = self._db.execute(
                "DELETE FROM auth_bots WHERE id = ? AND owner_id = ?",
                (bot_id, owner_id),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                raise PermissionDeniedError("Bot not found or not owned by you")
            for app_id in app_ids:
                self._db.execute(
                    "UPDATE app_oauth_tokens SET revoked = 1 "
                    "WHERE application_id = ? AND revoked = 0",
                    (app_id,),
                )
                self._db.execute(
                    "UPDATE app_oauth_codes SET used = 1 "
                    "WHERE application_id = ? AND used = 0",
                    (app_id,),
                )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "bot delete rollback failed for bot %s: %s", bot_id, rb_exc
                    )
            raise
        # A deleted bot must stop authenticating immediately, not when the
        # stale cached TokenInfo finally expires.
        invalidate_pattern("token_verify:*")
        self._close_revoked_bot_gateway_connections(bot_id, "Bot deleted")
        self._log_audit(AuditEventType.BOT_DELETED, owner_id, True)
        return True

    def _read_bot_display_name(self, row: Dict) -> str:
        if row.get("display_name_encrypted"):
            try:
                return self.crypto.decrypt_data(
                    row["display_name_encrypted"], context=f"bot:{row['id']}"
                )
            except Exception as exc:
                # Fall back to the stored plaintext name; a glance at the log
                # is enough to spot a bot whose ciphertext no longer opens.
                logger.debug(
                    f"bot {row.get('id')} display name decryption failed: {exc}"
                )
        return row.get("display_name", "")
