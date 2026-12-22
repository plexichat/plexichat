"""
Password management mixin providing check_password_change_required, change_password, and change_admin_password.
"""

import time
from typing import Tuple, Optional

import utils.config as config
import utils.logger as logger

from typing import Any


from .helpers import (
    _check_admin_password_budget,
    _sync_password_to_auth_users,
    _verify_admin_password,
)


# Write-time admin hierarchy guard for the force-password-change UPDATE. The
# public wrapper samples ``can_manage_admin`` before calling this helper, but
# that is a separate, autocommitted read: a target promoted (or an actor
# demoted) in the gap would still be rotated and have its sessions evicted.
# Folding the same ``actor_pos > target_pos`` comparison into the UPDATE's
# WHERE clause makes the write a compare-and-swap against the *current* role
# positions, so a stale authorization matches zero rows. Fixed SQL text; the
# ids are bound parameters.
_HIERARCHY_WRITE_GUARD = (
    " AND (SELECT COALESCE(MAX(r.position), 0) "
    "FROM admin_roles r "
    "JOIN admin_role_assignments a ON r.id = a.role_id "
    "WHERE a.admin_id = ?) > "
    "(SELECT COALESCE(MAX(r.position), 0) "
    "FROM admin_roles r "
    "JOIN admin_role_assignments a ON r.id = a.role_id "
    "WHERE a.admin_id = ?)"
)


# Static password-policy denylist. Built once at import time instead of on
# every change-password request: the list never changes and allocating it in
# the hot path is avoidable work. The policy *thresholds* remain config-driven
# (see _validate_password_policy); only this fixed set is cached here.
def _conditional_update_consumed(cursor: Any) -> bool:
    """True only when a conditional UPDATE affirmatively matched one row.

    A DB-API driver may report None or -1 when it cannot determine the
    affected row count. Neither means the row was updated, so a guard built
    on "rowcount == 0" (or on truthiness) would let a stale password check
    overwrite a credential rotated between the read and the write. ``bool``
    is excluded explicitly: it is an int subclass but never a row count.
    """
    rowcount = getattr(cursor, "rowcount", None)
    return (
        isinstance(rowcount, int) and not isinstance(rowcount, bool) and rowcount >= 1
    )


_COMMON_PASSWORDS = frozenset(
    {
        "password",
        "123456",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "monkey",
        "dragon",
        "master",
        "hello",
        "football",
        "iloveyou",
    }
)


class PasswordMixin:
    _db: Any

    """Password policy and change management."""

    def _rotate_admin_password_and_revoke_sessions(
        self,
        admin_id: int,
        new_hash: str,
        now: int,
        expected_hash: Optional[str] = None,
    ) -> bool:
        """Write a new password hash and evict every admin session atomically.

        SECURITY: the hash write and the ``admin_sessions`` eviction are ONE
        credential transition. Admin bearer tokens are verified by token hash
        and expiry only -- there is no password-version check -- so a stolen
        token survives a rotation unless its row is deleted. SQLite runs with
        isolation_level=None (each execute() commits immediately), so the old
        back-to-back writes left a window where the new hash was live while a
        pre-rotation admin token still authenticated. Hold both writes in one
        transaction so a failure in either rolls the whole rotation back; fall
        back to autocommit only for DB doubles/drivers without transaction
        control.

        When ``expected_hash`` is supplied the UPDATE is additionally a
        compare-and-swap against the exact credential snapshot that was
        verified by the caller. A sibling worker rotating the credential
        between the read and this write must not be silently overwritten by a
        stale decision (including its session eviction and auth_users sync).
        An unknown or boolean rowcount is not proof of a won claim, so the
        shared ``_conditional_update_consumed`` helper denies it too.

        Returns True when the rotation committed (or autocommitted), False when
        the conditional UPDATE lost the race. Other failures are re-raised
        after a best-effort rollback.
        """
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            # A rotation is a credential transition for the admin row itself:
            # its OTP backup codes are standalone second factors minted under
            # the old password (redeeming one needs no TOTP secret), so they
            # must die with it. Clear both the legacy plaintext blob and the
            # digest list in the SAME write as the new hash, mirroring the
            # main-app cleanup in ``_sync_password_to_auth_users`` and the
            # user-facing change/reset paths.
            if expected_hash is None:
                cursor = self._db.execute(
                    "UPDATE admin_users SET password_hash = ?, force_password_change = 0, "
                    "last_password_change = ?, backup_codes = NULL, backup_codes_hash = NULL "
                    "WHERE id = ?",
                    (new_hash, now, admin_id),
                )
            else:
                # CAS the rotation against the verified credential snapshot.
                cursor = self._db.execute(
                    "UPDATE admin_users SET password_hash = ?, force_password_change = 0, "
                    "last_password_change = ?, backup_codes = NULL, backup_codes_hash = NULL "
                    "WHERE id = ? AND password_hash = ?",
                    (new_hash, now, admin_id, expected_hash),
                )
            if expected_hash is not None and not _conditional_update_consumed(cursor):
                # No row matched: the snapshot went stale. Roll back any
                # transaction work and report the lost race without evicting
                # sessions (the winner owns that rotation).
                if supports_txn:
                    self._db.rollback()
                return False
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ?", (admin_id,)
            )
            if supports_txn:
                self._db.commit()
            return True
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "Admin password rotation rollback failed for admin %s: %s",
                        admin_id,
                        rb_exc,
                    )
            raise

    def check_password_change_required(self, admin_id: int) -> bool:
        """Check if admin is required to change password."""
        admin_config = config.get("admin_ui", {})

        if not admin_config.get("force_password_change_first_login", True):
            return False

        row = self._db.fetch_one(
            "SELECT force_password_change, last_password_change FROM admin_users WHERE id = ?",
            (admin_id,),
        )

        if not row:
            return False

        if isinstance(row, dict):
            force_change = bool(row.get("force_password_change", 0))
            last_password_change = row.get("last_password_change")
        else:
            force_change = bool(row[0]) if len(row) > 0 else False
            last_password_change = row[1] if len(row) > 1 else None

        if force_change:
            return True

        password_policy = admin_config.get("security", {}).get("password_policy", {})
        change_interval_days = password_policy.get("change_interval_days", 90)

        if last_password_change and change_interval_days > 0:
            now = int(time.time())
            days_since_change = (now - last_password_change) / (24 * 3600)
            if days_since_change >= change_interval_days:
                return True

        return False

    def _validate_password_policy(self, new_password: str) -> Tuple[bool, str]:
        """Validate new password against configured policy. Returns (valid, message)."""
        # Admin-set and admin-rotated passwords are written into auth_users and
        # authenticate through the same credential store as user passwords.
        # The local policy below is an *extra* layer, not a replacement for the
        # shared policy that registration, self-service change and token reset
        # enforce. Without this, a privileged write could install a credential
        # over the shared length ceiling or on the bundled breached-password
        # list that every other path rejects.
        try:
            from src.core.auth.passwords import validate_password as validate_shared

            shared = validate_shared(new_password)
        except Exception as exc:
            # Fail closed: an unusable shared policy must never be treated as
            # "no objections" for a privileged credential mutation.
            logger.debug(f"shared password policy unavailable: {exc}")
            return False, "Password strength policy is temporarily unavailable"
        if not shared.valid:
            return (
                False,
                shared.issues[0]
                if shared.issues
                else "Password does not meet the password policy",
            )

        admin_config = config.get("admin_ui", {})
        password_policy = admin_config.get("security", {}).get("password_policy", {})

        min_length = password_policy.get("min_length", 12)
        require_uppercase = password_policy.get("require_uppercase", True)
        require_lowercase = password_policy.get("require_lowercase", True)
        require_numbers = password_policy.get("require_numbers", True)
        require_special_chars = password_policy.get("require_special_chars", True)
        prevent_common_passwords = password_policy.get("prevent_common_passwords", True)

        if len(new_password) < min_length:
            return False, f"Password must be at least {min_length} characters"

        if require_uppercase and not any(c.isupper() for c in new_password):
            return False, "Password must contain at least one uppercase letter"

        if require_lowercase and not any(c.islower() for c in new_password):
            return False, "Password must contain at least one lowercase letter"

        if require_numbers and not any(c.isdigit() for c in new_password):
            return False, "Password must contain at least one number"

        if require_special_chars and not any(
            c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in new_password
        ):
            return False, "Password must contain at least one special character"

        if prevent_common_passwords and new_password.lower() in _COMMON_PASSWORDS:
            return (
                False,
                "Password is too common, please choose a stronger password",
            )

        return True, ""

    def change_password(
        self, admin_id: int, current_password: str, new_password: str
    ) -> Tuple[bool, str]:
        """Change admin password with policy validation."""
        # This self-service route re-verifies the current password from an
        # already authenticated admin session, bypassing the per-IP login
        # limiter. Charge the same account-scoped, fail-closed budget as
        # login / step-up reauth / backup-code regeneration BEFORE any
        # Argon2 work, or a caller holding a stolen session gets an
        # unlimited online password oracle. Deny uniformly with a wrong
        # password so the budget stays unobservable.
        if not _check_admin_password_budget(admin_id):
            return False, "Incorrect current password"

        valid, _row, message = _verify_admin_password(
            self._db, admin_id, current_password
        )
        if not valid:
            return False, message

        valid, msg = self._validate_password_policy(new_password)
        if not valid:
            return False, msg

        import src.utils.encryption as encryption

        new_hash = encryption.hash_password(new_password)
        now = int(time.time())

        # SECURITY: CAS the rotation against the exact credential snapshot
        # ``_verify_admin_password`` verified above, and commit the hash write
        # together with the session eviction (see the rotation helper). A
        # sibling worker rotating the credential between the read and this
        # write used to be silently overwritten by the stale decision. Zero
        # matched rows means the snapshot went stale, so deny.
        verified_hash = (
            _row.get("password_hash")
            if isinstance(_row, dict)
            else (_row[2] if _row is not None else None)
        )
        if not self._rotate_admin_password_and_revoke_sessions(
            admin_id, new_hash, now, expected_hash=verified_hash
        ):
            return False, "Password changed concurrently; retry"

        username = _row["username"] if _row and isinstance(_row, dict) else "admin"
        if username:
            _sync_password_to_auth_users(self._db, str(username), new_hash)
        return True, "Password updated successfully"

    def set_password(self, admin_id: int, new_password: str) -> Tuple[bool, str]:
        """Set an admin password after delegated authorization.

        This is intentionally separate from ``change_password``: callers such
        as the hierarchy-checked admin-management route have already
        authorized the target and must not need the target's old password.
        The same policy, timestamp, session revocation, and auth-user sync
        rules still apply.
        """
        row = self._db.fetch_one(
            "SELECT username FROM admin_users WHERE id = ?", (admin_id,)
        )
        if not row:
            return False, "Admin user not found"

        valid, message = self._validate_password_policy(new_password)
        if not valid:
            return False, message

        import src.utils.encryption as encryption

        new_hash = encryption.hash_password(new_password)
        now = int(time.time())
        self._rotate_admin_password_and_revoke_sessions(admin_id, new_hash, now)

        username = row.get("username") if isinstance(row, dict) else row[0]
        if username:
            _sync_password_to_auth_users(self._db, str(username), new_hash)
        return True, "Password updated successfully"

    def change_admin_password(
        self, admin_id: int, old_password: str, new_password: str
    ) -> Tuple[bool, str]:
        """Change admin password with validation."""
        import src.utils.encryption as encryption

        row = self._db.fetch_one(
            "SELECT password_hash FROM admin_users WHERE id = ?", (admin_id,)
        )

        if not row:
            return False, "Admin user not found"

        if isinstance(row, dict):
            current_hash = row.get("password_hash")
        else:
            current_hash = row[0]

        if not current_hash or not encryption.verify_password(
            old_password, str(current_hash)
        ):
            return False, "Current password is incorrect"

        valid, msg = self._validate_password_policy(new_password)
        if not valid:
            return False, msg

        new_hash = encryption.hash_password(new_password)
        now = int(time.time())
        self._rotate_admin_password_and_revoke_sessions(admin_id, new_hash, now)

        admin_row = self._db.fetch_one(
            "SELECT username FROM admin_users WHERE id = ?", (admin_id,)
        )
        if admin_row:
            username = (
                admin_row.get("username")
                if isinstance(admin_row, dict)
                else admin_row[0]
            )
            if username:
                _sync_password_to_auth_users(self._db, str(username), new_hash)

        return True, "Password changed successfully"

    def admin_force_password_change_target(
        self,
        acting_admin_id: int,
        target_admin_id: int,
        client_ip: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Deprecated mixin entry point — use the free function
        :func:`force_password_change_target` in this module instead.
        Retained so existing imports keep working.
        """
        return force_password_change_target(
            db=self._db,
            acting_admin_id=acting_admin_id,
            target_admin_id=target_admin_id,
            client_ip=client_ip,
        )


def force_password_change_target(
    db: Any,
    acting_admin_id: int,
    target_admin_id: int,
    client_ip: Optional[str] = None,
) -> Tuple[bool, str]:
    """Force another administrator to rotate their password on next login.

    This is a **service-layer** helper.  The route layer MUST already
    have validated the caller has ``admin.edit`` permission via
    ``require_admin_permission``; this function additionally:

    * coerces ``target_admin_id`` to ``int`` and rejects invalid input,
    * confirms the target admin exists,
    * refuses to target oneself (use :py:meth:`PasswordMixin.change_password`
      for self-service rotation),
    * refuses the privileged mutation (`return False`) when the audit
      module can't be imported — a force-password-change without a
      guaranteed audit row would break the audit-trail invariant,
    * emits the audit-log row under the same atomic boundary as the SQL
      UPDATE so a "mutated-but-un-audited" row cannot exist.

    Audit-trail invariant has two paths depending on driver transaction
    support:

    * **Transactional drivers** (Postgres, recent SQLite): BEGIN first,
      then UPDATE + audit_log + COMMIT under one boundary.  Failed audit
      rolls the UPDATE back via ``db.rollback()``.
    * **Non-transactional drivers** (SQLite autocommit, ephemeral test
      backends, OR a transactional driver whose ``BEGIN`` just raised):
      audit FIRST, then UPDATE only if audit succeeded.  This blocks the
      "mutated-but-un-audited" tail-state race that earlier
      implementations accepted as a CRITICAL-only failure.

    Implementation lives outside :class:`PasswordMixin` so it can be
    called as a plain function with an explicit ``db`` argument, without
    the caller having to spin up a mixin pseudo-instance just to bind
    ``_db``.
    """
    try:
        target_id = int(target_admin_id)
    except (TypeError, ValueError):
        return False, "Invalid admin ID"

    if int(acting_admin_id) == target_id:
        return False, "Use change_password() to rotate your own credentials"

    row = db.fetch_one(
        "SELECT id FROM admin_users WHERE id = ?",
        (target_id,),
    )
    if not row:
        return False, "Target admin does not exist"

    # Resolve the audit-log entry point up-front.  If the module is
    # unavailable we refuse the privileged mutation rather than
    # silently mutate state.
    try:
        from src.core.admin.permissions import log_admin_action
    except Exception:  # pragma: no cover -- audit module unavailable
        log_admin_action = None

    if log_admin_action is None:
        logger.critical(
            "AUDIT-MISMATCH: force_password_change could not import "
            "audit module for admin %s -> %s; refusing mutation",
            acting_admin_id,
            target_id,
        )
        return False, "Audit module unavailable"

    # Attempt to open a transaction.  If BEGIN raises mid-flight, we
    # flip ``rollback_supported`` to False and the audit-first gate
    # below re-runs.  Doing BEGIN FIRST (rather than letting the
    # audit-first branch skip entirely when we entered with
    # rollback_supported=True) closes the prior mid-flight invariant
    # break the reviewer flagged.
    rollback_supported = hasattr(db, "begin_transaction") and hasattr(db, "commit")
    if rollback_supported:
        try:
            db.begin_transaction()
        except Exception as tx_exc:  # pragma: no cover
            rollback_supported = False
            logger.warning(
                "force_password_change: transaction begin failed (%s); "
                "falling back to audit-first non-atomic write",
                tx_exc,
            )

    # Audit-first path: when no transaction can protect us, the audit
    # row must be persisted BEFORE the UPDATE so a failing audit
    # never leaves the DB in a mutated-but-un-audited state.
    if not rollback_supported:
        try:
            audit_ok = log_admin_action(
                db,
                acting_admin_id,
                "force_password_change",
                "admin_user",
                target_id,
                {"message": f"Forced password change for admin {target_id}"},
                client_ip or "unknown",
            )
        except Exception as audit_exc:
            logger.critical(
                "AUDIT-MISMATCH: force_password_change audit log write "
                "failed for admin %s -> %s (no transaction support; "
                "UPDATE refused): %s",
                acting_admin_id,
                target_id,
                audit_exc,
            )
            return False, f"Audit log failed: {audit_exc}"
        # log_admin_action swallows its own write errors and reports them via
        # its return value, not by raising. A falsy result therefore means no
        # audit row exists - the privileged UPDATE must not proceed.
        if not audit_ok:
            logger.critical(
                "AUDIT-MISMATCH: force_password_change audit write reported "
                "failure for admin %s -> %s (no transaction support; "
                "UPDATE refused)",
                acting_admin_id,
                target_id,
            )
            return False, "Audit log failed"

    # Re-assert the hierarchy *as the write executes*. The pre-check in the
    # public wrapper used a cached position snapshot; without this guard a
    # target promoted in that window would still be rotated by an actor who no
    # longer outranks it. A lost race is a refusal, not a silent success.
    cursor = db.execute(
        "UPDATE admin_users SET force_password_change = 1 "
        "WHERE id = ?" + _HIERARCHY_WRITE_GUARD,
        (target_id, acting_admin_id, target_id),
    )
    rowcount = getattr(cursor, "rowcount", None)
    if isinstance(rowcount, int) and rowcount <= 0:
        if rollback_supported:
            try:
                db.rollback()
            except Exception:  # pragma: no cover - best effort cleanup
                pass
        return (
            False,
            "Insufficient role position to force this admin's password change "
            "(hierarchy changed concurrently)",
        )

    # Revoking the target's live admin sessions is part of this mutation, not
    # a side effect for the caller to perform after we return. The flag is
    # only consulted at login, so a bearer token minted before an operator
    # forced this rotation stays valid until natural expiry unless its row is
    # deleted. Issuing the DELETE *after* the service committed split the flag
    # flip and the revocation across two autocommit writes: a crash or a
    # failed DELETE in that window left the suspected-compromised account
    # still able to use old admin tokens. Execute it here so it lands in the
    # same transaction as the flag update (and rolls back with it).
    if not rollback_supported:
        try:
            db.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (target_id,))
        except Exception as del_exc:  # pragma: no cover - driver failure
            logger.critical(
                "force_password_change: session revocation failed for admin %s "
                "(no transaction support): %s",
                target_id,
                del_exc,
            )
            return False, f"Could not revoke admin sessions: {del_exc}"

    # Transactional path: emit the audit under the same transaction
    # and rollback on any failure so the UPDATE and the audit row
    # stay synchronised.
    if rollback_supported:
        audit_failed = False
        try:
            audit_ok = log_admin_action(
                db,
                acting_admin_id,
                "force_password_change",
                "admin_user",
                target_id,
                {"message": f"Forced password change for admin {target_id}"},
                client_ip or "unknown",
            )
            # log_admin_action swallows its own write errors and reports them
            # via its return value. Treat a falsy result exactly like a raised
            # error so a mutated-but-un-audited row cannot be committed.
            audit_failed = not audit_ok
        except Exception as audit_exc:
            audit_failed = audit_exc
        if audit_failed:
            logger.critical(
                "AUDIT-MISMATCH: force_password_change audit log write "
                "failed for admin %s -> %s; rolling back: %s",
                acting_admin_id,
                target_id,
                audit_failed,
            )
            try:
                db.rollback()
            except Exception as rb_exc:  # pragma: no cover
                logger.critical(
                    "AUDIT-MISMATCH: rollback after failed audit also "
                    "failed for admin %s: %s",
                    target_id,
                    rb_exc,
                )
            return False, f"Audit log failed: {audit_failed}"
        # Revoke live admin sessions under this same transaction, after the
        # audit gate has passed and before COMMIT, so the flag, the audit row
        # and the session eviction become visible atomically.
        try:
            db.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (target_id,))
        except Exception as del_exc:
            logger.critical(
                "force_password_change: session revocation failed for admin %s; "
                "rolling back: %s",
                target_id,
                del_exc,
            )
            try:
                db.rollback()
            except Exception as rb_exc:  # pragma: no cover
                logger.critical(
                    "force_password_change: rollback after failed session "
                    "revocation also failed for admin %s: %s",
                    target_id,
                    rb_exc,
                )
            return False, f"Could not revoke admin sessions: {del_exc}"
        try:
            db.commit()
        except Exception as commit_exc:  # pragma: no cover
            logger.critical(
                "force_password_change: commit failed for admin %s: %s",
                target_id,
                commit_exc,
            )
            return False, "Could not persist password change"

    return True, "Password change forced successfully"
