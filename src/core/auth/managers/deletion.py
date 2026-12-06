import time
import hashlib
from typing import Optional

import utils.logger as logger
from src.core.database import invalidate_pattern
from src.core.database.cache.session import _glob_safe_id

from ..exceptions import (
    UserNotFoundError,
    InvalidCredentialsError,
    TwoFactorInvalidError,
)
from .. import totp as totp_module


from .protocol import AuthManagerProtocol


def _invalidate_user_data_cache(user_id: int) -> None:
    """Drop one user's cached rows without evicting numeric-prefix neighbours.

    The old ``user_data:*<uid>*`` glob used the id as a *substring*: scheduling
    or purging user 42 also evicted every cached entry whose id contained
    ``42`` (4, 142, 420, ...). On a scaled fleet one deletion turned into a
    fleet-wide re-fetch of a high-cardinality namespace, and the glob never
    cleared the real ``user_data:int:<uid>`` row key. Anchor the id to a
    complete segment, clear the row key and the plain/typed tiers, and refuse
    ids carrying glob metacharacters.
    """
    uid = _glob_safe_id(user_id)
    if uid is None:
        logger.warning(
            "Refusing to build user-data cache invalidation pattern from "
            "non-numeric user id %r",
            user_id,
        )
        return
    invalidate_pattern(f"user_data:int:{uid}")
    invalidate_pattern(f"user_data:{uid}")
    invalidate_pattern(f"user_data:{uid}:*")


class DeletionMixin(AuthManagerProtocol):
    def schedule_account_deletion(
        self, user_id: int, password: str, totp_code: Optional[str] = None
    ) -> bool:
        row = self._db.fetch_one(
            "SELECT username, email_encrypted, password_hash, totp_enabled, totp_secret_encrypted FROM auth_users WHERE id = ?",
            (user_id,),
        )
        if not row:
            raise UserNotFoundError("User not found")

        if not self.crypto.verify_password(password, row["password_hash"]):
            raise InvalidCredentialsError("Incorrect password")

        if row["totp_enabled"]:
            if not totp_code:
                raise TwoFactorInvalidError("2FA code required")

            # This is a 6-digit TOTP step-up just like complete_2fa /
            # confirm_2fa / disable_2fa, so it must charge the same shared,
            # account-scoped guessing budget. Without it the deletion step-up
            # was the only TOTP-verifying entry point with no brute-force
            # guard at all: a caller holding a valid session and the account
            # password could guess the second factor without limit. The
            # limiter is fail-closed -- it raises TwoFactorInvalidError on a
            # backend fault rather than letting verification proceed.
            self._check_and_record_2fa_attempt(user_id)

            # The secret is stored by ``setup_2fa`` via
            # ``totp_module.encrypt_totp_secret`` (no AAD context); decrypt it
            # through the same helper. Passing ``context=str(user_id)`` here
            # failed the GCM integrity check for every 2FA user.
            secret = totp_module.decrypt_totp_secret(row["totp_secret_encrypted"])
            if not totp_module.verify_totp_code(
                secret,
                totp_code,
                user_id=user_id,
                purpose="delete_account",
                acting_user_id=user_id,
            ):
                raise TwoFactorInvalidError("Invalid 2FA code")

        grace_days = self._config.get("account_deletion", {}).get(
            "grace_period_days", 30
        )
        now = self._get_timestamp()
        # ``_get_timestamp()`` is milliseconds; the grace period is days, so
        # convert days -> ms (86400 s/day * 1000 ms/s). Mixing units here
        # previously made 30-day grace periods expire in ~43 minutes.
        deletion_at = now + (grace_days * 86400 * 1000)

        record_id = self._generate_id()
        identifier = row["username"]

        # SECURITY: freezing the account (the state write plus its deletion
        # record) and retiring every auth session (``self.logout_all``) are ONE
        # credential transition. SQLite runs with isolation_level=None (each
        # execute() commits immediately), so the old back-to-back autocommit
        # writes left a half-transition: a crash or a failed session revoke
        # AFTER the freeze left a "frozen" account whose pre-schedule bearer
        # sessions still had full access, while a mid-sequence failure left a
        # deletion record for an account that was never frozen. Hold every DB
        # write in ONE transaction so a failure anywhere rolls the whole
        # transition back. Fall back to legacy autocommit only for DB
        # doubles/drivers without transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            # SEC-185: the SELECT above is an authority snapshot. The verified
            # password/2FA credential and the account's deletion status can rotate
            # or be claimed by a sibling worker between that read and this write,
            # so an unconditional ``UPDATE ... WHERE id`` let a stale caller freeze
            # an account whose credentials had changed, or let two callers both
            # schedule (and both insert a record for) the same deletion. Recompute
            # the predicate inside the UPDATE (compare-and-swap) and fail closed on
            # a zero or untrustworthy rowcount. The guarded write runs BEFORE the
            # deletion record is inserted, so a lost race cannot leave an orphan
            # record behind.
            cursor = self._db.execute(
                "UPDATE auth_users SET deletion_status = 'frozen', deletion_at = ? "
                "WHERE id = ? AND deletion_status = 'active' "
                "AND password_hash = ? "
                "AND COALESCE(totp_enabled, 0) = COALESCE(?, 0) "
                "AND COALESCE(totp_secret_encrypted, '') = COALESCE(?, '')",
                (
                    deletion_at,
                    user_id,
                    row["password_hash"],
                    row["totp_enabled"],
                    row["totp_secret_encrypted"],
                ),
            )
            rowcount = getattr(cursor, "rowcount", None)
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                raise InvalidCredentialsError(
                    "Account credentials changed concurrently; retry"
                )

            self._db.execute(
                "INSERT INTO auth_deletion_records (id, user_id, identifier_hash, status, scheduled_at) VALUES (?, ?, ?, ?, ?)",
                (
                    record_id,
                    user_id,
                    hashlib.sha256(identifier.encode()).hexdigest(),
                    "frozen",
                    now,
                ),
            )
            # SECURITY: admin-panel sessions are a live credential family that
            # ``logout_all`` below does not touch -- it revokes
            # ``auth_sessions`` only. ``admin_sessions`` rows authenticate
            # admin routes by token hash + expiry, and ``validate_session``
            # gates them on the linked auth account's state, so a frozen
            # account's admin bearer would otherwise keep full admin access
            # for its whole lifetime (and a timed/rollback re-freeze could
            # leave it valid even longer). Retire both mappings in the SAME
            # transaction as the freeze, exactly as password change/reset and
            # lock_user do: the id-equality mapping and the username-linked
            # admin row (``admin_users.id`` differs from ``auth_users.id``).
            # Fail closed: a failed delete rolls the whole freeze back.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ? OR admin_id IN ("
                "SELECT a.id FROM admin_users a "
                "JOIN auth_users u ON u.username = a.username "
                "WHERE u.id = ?)",
                (user_id, user_id),
            )
            self.logout_all(user_id)
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "account deletion scheduling rollback failed for user %s: %s",
                        user_id,
                        rb_exc,
                    )
            raise
        # Record the audit event only after the transition commits, so a
        # rolled-back schedule cannot leave a phantom SCHEDULED event behind.
        self.deletion_log.log_event(
            user_id,
            "SCHEDULED",
            identifier,
            {"scheduled_at": now, "deletion_at": deletion_at},
        )

        invalidate_pattern(f"user_profile:{user_id}")
        _invalidate_user_data_cache(user_id)
        logger.info(
            f"Account scheduled for deletion: user_id={user_id}, scheduled_at={now}, deletion_at={deletion_at}"
        )
        return True

    def cancel_account_deletion(
        self, user_id: int, admin_id: Optional[int] = None
    ) -> bool:
        row = self._db.fetch_one(
            "SELECT username FROM auth_users WHERE id = ?", (user_id,)
        )
        if not row:
            raise UserNotFoundError("User not found")

        self._db.execute(
            "UPDATE auth_users SET deletion_status = 'active', deletion_at = NULL WHERE id = ?",
            (user_id,),
        )

        self._db.execute(
            "DELETE FROM auth_deletion_records WHERE user_id = ?", (user_id,)
        )

        self.deletion_log.log_event(
            user_id, "CANCELLED", row["username"], {"admin_id": admin_id}
        )

        invalidate_pattern(f"user_profile:{user_id}")
        logger.info(
            f"Account deletion cancelled: user_id={user_id}, cancelled_by={admin_id or 'user'}"
        )
        return True

    def delay_account_deletion(
        self, user_id: int, deletion_at: int, admin_id: Optional[int] = None
    ) -> bool:
        row = self._db.fetch_one(
            "SELECT username, deletion_status FROM auth_users WHERE id = ?",
            (user_id,),
        )
        if not row:
            raise UserNotFoundError("User not found")

        if row["deletion_status"] != "frozen":
            raise ValueError("Account is not scheduled for deletion")

        # ``deletion_at`` is stored in MILLISECONDS (see
        # schedule_account_deletion / AccountReaper.harvest), but callers
        # (e.g. the admin delay endpoint) supply seconds-epoch values.
        # Storing a seconds value raw would place the deadline in 1970 and
        # the reaper would purge the account on its NEXT cycle — the exact
        # ms/s collision this module guards against. Normalize defensively:
        # anything below 1e11 is unambiguously seconds-scale (ms-epoch today
        # is ~1.8e12) and is converted; anything else is already ms.
        try:
            deletion_at = int(deletion_at)
        except (TypeError, ValueError) as exc:
            raise ValueError("deletion_at must be an integer epoch") from exc
        if deletion_at <= 0:
            raise ValueError("deletion_at must be in the future")
        if deletion_at < 100_000_000_000:
            deletion_at *= 1000
        now_ms = int(time.time() * 1000)
        if deletion_at <= now_ms:
            raise ValueError("deletion_at must be in the future")

        logger.info(f"Delay deletion: user_id={user_id}, deletion_at={deletion_at}")

        self._db.execute(
            "UPDATE auth_users SET deletion_at = ? WHERE id = ?",
            (deletion_at, user_id),
        )

        self.deletion_log.log_event(
            user_id,
            "DELAYED",
            row["username"],
            {
                "admin_id": admin_id,
                "deletion_at": deletion_at,
            },
        )

        invalidate_pattern(f"user_profile:{user_id}")
        logger.info(
            f"Account deletion delayed: user_id={user_id}, deletion_at={deletion_at}, delayed_by={admin_id or 'user'}"
        )
        return True

    def force_purge_account(self, user_id: int, admin_id: Optional[int] = None) -> bool:
        row = self._db.fetch_one(
            "SELECT username, deletion_status FROM auth_users WHERE id = ?",
            (user_id,),
        )
        if not row:
            raise UserNotFoundError("User not found")

        # AUDIT-FIRST: an irreversible purge must never proceed without a
        # tamper-evident deletion-audit row. ``DeletionLog.log_event`` reports
        # a failed append (missing chain key or write error) by returning
        # ``None`` rather than raising, so its result MUST be checked before
        # any erasure side effect -- the same invariant
        # ``force_password_change_target`` enforces for the admin audit log.
        # The approval gate only authorizes the action; it is not an audit
        # sink and has a single-admin bypass.
        audit_checksum = self.deletion_log.log_event(
            user_id,
            "FORCE_PURGED",
            row["username"],
            {"admin_id": admin_id, "reason": "Admin force purge"},
        )
        if not audit_checksum:
            logger.error(
                "AUDIT-MISMATCH: force_purge_account could not write the "
                "deletion audit row for user %s (admin %s); refusing erasure",
                user_id,
                admin_id,
            )
            raise RuntimeError("Deletion audit log unavailable; force purge refused")

        from src.core.auth.reaper import AccountReaper

        # ``self`` IS the auth manager here (DeletionMixin is mixed into it);
        # the reaper's optional auth hook (e.g. logout_all during rollback
        # protection) expects that module, not a config dict.
        reaper = AccountReaper(self._db, self)
        # REAPER_PURGE_POSTCONDITION_GUARD -- fail closed when the reaper
        # did not actually erase the account. AccountReaper.purge_user
        # catches erasure errors internally and returns no success signal,
        # so the only reliable post-condition is that its final
        # DELETE FROM auth_users removed the row. Publishing
        # deletion_status='purged' and dropping the deletion record while
        # the account still exists would be a false terminal state: the
        # reaper would no longer retry it on the next harvest cycle and the
        # transition would be unaudited.
        try:
            reaper.purge_user(user_id, row["username"])
        except Exception as purge_exc:
            self.deletion_log.log_event(
                user_id,
                "PURGE_FAILED",
                row["username"],
                {"admin_id": admin_id, "reason": str(purge_exc)},
            )
            logger.error(
                "Force purge: reaper refused/failed to erase user %s (admin %s): %s",
                user_id,
                admin_id,
                purge_exc,
            )
            raise

        if (
            self._db.fetch_one("SELECT id FROM auth_users WHERE id = ?", (user_id,))
            is not None
        ):
            self.deletion_log.log_event(
                user_id,
                "PURGE_FAILED",
                row["username"],
                {
                    "admin_id": admin_id,
                    "reason": "Reaper returned without erasing the account",
                },
            )
            logger.error(
                "Force purge: user %s still present after reaper purge "
                "(admin %s); refusing to mark purged",
                user_id,
                admin_id,
            )
            raise RuntimeError(
                "Account purge did not complete; deletion left for reaper retry"
            )

        self._db.execute(
            "UPDATE auth_users SET deletion_status = 'purged', deletion_at = ? WHERE id = ?",
            # deletion_at is stored in milliseconds everywhere (see
            # schedule_account_deletion / AccountReaper.harvest).
            (int(time.time() * 1000), user_id),
        )

        self._db.execute(
            "DELETE FROM auth_deletion_records WHERE user_id = ?", (user_id,)
        )

        invalidate_pattern(f"user_profile:{user_id}")
        _invalidate_user_data_cache(user_id)
        # A force purge is immediate; unlike the reaper's frozen-account
        # harvest (whose sessions were revoked at scheduling time) a
        # bearer/cookie token used moments before this call still has a warm
        # ``token_verify:*`` verdict carrying the deleted user's id, permissions
        # and account flags. Without dropping it, the credential keeps
        # authenticating from cache after the account and session rows are gone.
        # Clear the auth/authorization caches so the next verify does a fresh
        # lookup, finds no session row and fails closed.
        try:
            from src.core.auth.privilege_cache import invalidate_privilege_caches

            invalidate_privilege_caches()
        except Exception as cache_exc:  # pragma: no cover - best effort
            logger.warning(
                "Force purge: auth privilege cache invalidation failed for %s: %s",
                user_id,
                cache_exc,
            )
        logger.warning(
            f"Account force purged: user_id={user_id}, purged_by={admin_id or 'system'}"
        )
        return True
