"""A banned/disabled account must not keep a usable bot token.

``src.core.admin.users.lock_user`` (the ban/suspend primitive behind the admin
lock endpoints) sets ``account_locked = 1``, revokes the target's auth sessions
and -- since the account-lock OAuth fix -- consumes its OAuth grants. It does
NOT retire bot credentials minted by the target. A bot token is a long-lived
bearer credential verified by ``AuthManager._verify_bot_token``: that check
validates only the bot's own row (disabled flag, token hash) and intersects the
bot's stored permission map with its owner's CURRENT permissions, but it never
looks at the owner's ``account_locked`` / ``deletion_status``. A token minted
before the ban therefore keeps authenticating on EVERY worker for as long as
the bot row lives, even though the owner was disabled to revoke exactly that
delegated access.

The test drives the real admin lock helper and verifies the bot token through a
second, independent DB handle pointed at the same database -- i.e. what a
sibling worker sees -- so a process-local cache trick cannot satisfy it.
"""

from __future__ import annotations

import uuid

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.database import Database

pytestmark = pytest.mark.auth


class TestLockOwnerBotTokenRevocation:
    def test_banned_owner_bot_token_denied_from_sibling_worker(
        self, db, auth_manager, test_user
    ) -> None:
        from src.core.admin.users import lock_user

        manager = auth_manager._manager
        suffix = uuid.uuid4().hex[:8]
        bot = auth_manager.create_bot(
            test_user.id,
            f"banned_owner_bot_{suffix}",
            "Banned Owner Bot",
        )
        token = bot.token

        # --- A sibling worker with its own DB handle on the same database. ---
        sibling_db = Database()
        original_db = manager._db
        try:
            manager._db = sibling_db

            # Non-vacuity: the bot credential is genuinely usable from the
            # sibling worker BEFORE the ban, and the owner/bot are in the
            # expected live state.
            before = manager.verify_token(token)
            assert before.valid is True
            assert before.token_type == "bot"
            assert before.user_id == test_user.id
            assert (
                db.fetch_one("SELECT disabled FROM auth_bots WHERE id = ?", (bot.id,))[
                    "disabled"
                ]
                == 0
            )
            assert (
                db.fetch_one(
                    "SELECT account_locked FROM auth_users WHERE id = ?",
                    (test_user.id,),
                )["account_locked"]
                == 0
            )

            # --- Admin bans/suspends the owner. ---
            assert lock_user(db, test_user.id, 3600, auth_manager) is True
            assert (
                db.fetch_one(
                    "SELECT account_locked FROM auth_users WHERE id = ?",
                    (test_user.id,),
                )["account_locked"]
                == 1
            ), "test must actually disable the account"

            # The ban must make the delegated bot credential unusable on the
            # sibling worker too. The decision has to come from authoritative
            # state every worker reads, not from a local cache eviction.
            with pytest.raises(TokenInvalidError):
                manager.verify_token(token)
        finally:
            manager._db = original_db
            sibling_db.close()
