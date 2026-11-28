from typing import Any, Optional, Dict, List

import utils.logger as logger
from src.core.database import invalidate_pattern

from ..exceptions import (
    UserNotFoundError,
    PermissionDeniedError,
    UserExistsError,
    BotLimitExceededError,
    AuthError,
)
from ..models import Bot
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
    def create_bot(
        self,
        owner_id: int,
        username: str,
        display_name: str,
        permissions: Optional[Dict[str, bool]] = None,
    ) -> Bot:
        owner_row = self._db.fetch_one(
            "SELECT permissions FROM auth_users WHERE id = ?", (owner_id,)
        )
        if not owner_row:
            raise UserNotFoundError("User not found")
        owner_perms = permissions_from_json(owner_row["permissions"])
        if not has_permission(owner_perms, "bots.create"):
            raise PermissionDeniedError("Missing required permission: bots.create")

        if self._db.fetch_one(
            "SELECT 1 FROM auth_users WHERE username = ?", (username,)
        ):
            raise UserExistsError("Bot creation failed")
        if self._db.fetch_one(
            "SELECT 1 FROM auth_bots WHERE username = ?", (username,)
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
            self._db.execute(
                "INSERT INTO auth_users (id, account_type, username, password_hash, permissions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    bot_id,
                    "bot",
                    username,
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
                    username,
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

        return Bot(
            id=bot_id,
            owner_id=owner_id,
            username=username,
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
            raise PermissionDeniedError("Bot not found or not owned by you")
        token, token_hash = create_bot_token(bot_id)
        cursor = self._db.execute(
            "UPDATE auth_bots SET token_hash = ? WHERE id = ? AND owner_id = ?",
            (token_hash, bot_id, owner_id),
        )
        if cursor.rowcount == 0:
            raise PermissionDeniedError("Bot not found or not owned by you")
        # The rotated-away token stays usable while its old ``TokenInfo``
        # lingers in the verify cache. Drop it AFTER the write so a concurrent
        # verification cannot re-cache the pre-rotation bot row.
        invalidate_pattern("token_verify:*")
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
        cursor = self._db.execute(
            "UPDATE auth_bots SET disabled = 1 WHERE id = ? AND owner_id = ?",
            (bot_id, owner_id),
        )
        if cursor.rowcount == 0:
            raise PermissionDeniedError("Bot not found or not owned by you")
        # _verify_bot_token rejects disabled bots at the DB layer, but a cached
        # TokenInfo would keep the disabled bot authenticating until TTL expiry.
        invalidate_pattern("token_verify:*")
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
        return True

    def delete_bot(self, owner_id: int, bot_id: int) -> bool:
        bot_row = self._db.fetch_one(
            "SELECT owner_id FROM auth_bots WHERE id = ?", (bot_id,)
        )
        if not bot_row:
            raise UserNotFoundError("Bot not found")
        if not _is_genuine_bot_owner(bot_row["owner_id"], owner_id):
            raise PermissionDeniedError("Bot not found or not owned by you")
        cursor = self._db.execute(
            "DELETE FROM auth_bots WHERE id = ? AND owner_id = ?", (bot_id, owner_id)
        )
        if cursor.rowcount == 0:
            raise PermissionDeniedError("Bot not found or not owned by you")
        # A deleted bot must stop authenticating immediately, not when the
        # stale cached TokenInfo finally expires.
        invalidate_pattern("token_verify:*")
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
