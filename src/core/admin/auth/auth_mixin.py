"""
Authentication mixin providing ensure_admin_user and authenticate_admin.
"""

import time

import utils.config as config

from typing import Any

from .dataclasses import AdminLoginResult
from .helpers import (
    _admin_login_principal,
    _check_admin_password_budget,
    _check_rate_limit,
    _create_otp_challenge,
    _generate_password,
    _save_admin_credentials,
    _sync_password_to_auth_users,
)
from .session_mixin import SessionMixin
from .password_mixin import PasswordMixin


def _stored_hash_is_argon2(password_hash: Any) -> bool:
    """True when a stored admin credential is an Argon2 hash.

    A peppered credential is an envelope around the PHC string
    (``$plexichat$pepper-v1$pid=v1$$argon2id$...``), so the algorithm has to be
    read from the inner hash. Comparing the envelope itself rejected every
    peppered admin credential: admin login answered ``Insecure password hash on
    file; contact operator`` for a valid password on any build that hashes with
    a pepper (found on the live 1.0.0a166 deployment).
    """
    if not isinstance(password_hash, str) or not password_hash:
        return False
    try:
        from src.utils.encryption.pepper import parse_envelope

        envelope = parse_envelope(password_hash)
    except Exception:
        return False
    inner = envelope[1] if envelope else password_hash
    return inner.startswith("$argon2")


# Denial paths must burn the same Argon2 work as a real password guess. Without
# this ballast, a missing admin or a budget-denied account returns in a fraction
# of the time of the wrong-password path, giving an unauthenticated caller a
# username/budget enumeration oracle. Mirrors the user-login dummy-hash path in
# ``src/core/auth/managers/base.py``.
# Structurally valid Argon2id PHC with an unusable digest, wrapped in the pepper
# envelope verification requires. ``EncryptionManager.verify_password`` rejects
# anything that is not a ``$plexichat$pepper-v1$pid=...$`` envelope BEFORE it
# touches the hasher, so the old bare PHC constant burned no Argon2 at all and
# silently reopened the timing oracle it was meant to close. The bogus pepper
# id can never be configured: its prehash lookup is skipped, then every
# configured pepper is tried against the unusable digest, paying exactly the
# Argon2 verifications a wrong-password attempt pays (one per configured
# pepper). A constant avoids building the ballast at runtime.
_DUMMY_ADMIN_PASSWORD_HASH = (
    "$plexichat$pepper-v1$pid=timing-dummy$$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"
)


def _dummy_admin_password_hash() -> str:
    """Return the fixed, non-matching peppered hash used for timing ballast."""
    return _DUMMY_ADMIN_PASSWORD_HASH


def _burn_dummy_admin_password_verify(password: str) -> None:
    """Do one Argon2 verification on a denial path to equalize timing."""
    import utils.logger as logger

    try:
        dummy_hash = _dummy_admin_password_hash()
        import src.utils.encryption as encryption

        encryption.verify_password(password, dummy_hash)
    except Exception as exc:
        # Ballast is best-effort: a broken/unconfigured pepper store must not
        # turn a denial into a 500. The real-credential path fails closed in
        # the same configuration, so there is no extra timing leak here.
        logger.debug(f"admin login timing ballast skipped: {exc}")


class AuthenticationMixin(SessionMixin, PasswordMixin):
    _db: Any

    """Authentication and user provisioning."""

    def ensure_admin_user(self, force: bool = False) -> None:
        """Ensure admin user exists, create with random password if not.

        If ``force`` is True and an admin user already exists, the existing
        row is deleted first and a fresh random password is generated. This
        is used by the ``reset-admin-password`` CLI command so operators can
        recover access when the bootstrap password has been lost.
        """
        db = self._db
        row = db.fetch_one("SELECT id FROM admin_users WHERE username = ?", ("admin",))
        if row and not force:
            return
        if row and force:
            db.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (row["id"],))
            db.execute(
                "DELETE FROM admin_role_assignments WHERE admin_id = ?", (row["id"],)
            )
            db.execute("DELETE FROM admin_users WHERE username = ?", ("admin",))
        password = _generate_password()
        import src.utils.encryption as encryption

        password_hash = encryption.hash_password(password)
        admin_id = encryption.generate_snowflake_id()
        now = int(time.time())
        # ``admin.setup()`` runs in every worker, so two workers can reach this
        # bootstrap at the same time on a fresh install. The insert is an
        # atomic create-if-absent (username is UNIQUE): the loser must not
        # abort its worker's startup, overwrite the credential file with a
        # password that was never stored, or seed roles for a row that lost.
        inserted = db.insert_or_ignore(
            "admin_users",
            [
                "id",
                "username",
                "password_hash",
                "email",
                "created_at",
                "must_setup_otp",
            ],
            (admin_id, "admin", password_hash, "admin@example.com", now, 1),
        )
        if inserted:
            _sync_password_to_auth_users(db, "admin", password_hash)
            _save_admin_credentials(password)

            import utils.logger as logger

            logger.info("Created admin user with random password using Argon2id")
        else:
            # Another worker won the insert between our existence check and
            # this write: converge on the surviving row so the role seed and
            # later reads use the id that actually exists.
            survivor = db.fetch_one(
                "SELECT id FROM admin_users WHERE username = ?", ("admin",)
            )
            if not survivor:
                raise RuntimeError("Failed to seed the admin user")
            resolved_id = (
                survivor.get("id") if isinstance(survivor, dict) else survivor[0]
            )
            if resolved_id is None:
                raise RuntimeError("Failed to seed the admin user")
            admin_id = int(resolved_id)

        # Idempotent and safe from every worker: keeps the built-in account
        # tied to the system roles even if the winning worker died between its
        # insert and the role seed.
        _seed_default_admin_roles(db, admin_id, now)

    def authenticate_admin(
        self, username: str, password: str, ip: str = "unknown"
    ) -> AdminLoginResult:
        """Authenticate admin user with password and optional OTP."""
        from src.core.database import reset_rate_limit

        admin_config = config.get("admin_ui", {})
        rate_config = admin_config.get("rate_limit", {})
        allowed, wait_seconds = _check_rate_limit(
            ip,
            rate_config.get("max_attempts", 5),
            rate_config.get("window_seconds", 300),
            rate_config.get("lockout_seconds", 900),
        )
        if not allowed:
            return AdminLoginResult(
                success=False,
                error=f"Too many login attempts. Try again in {wait_seconds} seconds.",
                rate_limited=True,
            )

        db = self._db
        # Admin accounts are provisioned through auth.register, which allows
        # exactly one account per LOWER(username). Every case spelling of an
        # admin name therefore names the same admin. A case-sensitive lookup
        # here let a caller rotate the spelling so each guess took the unknown
        # user branch: that branch only pays the per-IP limiter and never
        # reaches the per-account budget added to bound distributed guessing
        # against the admin account. Match the registration rule so every
        # variant resolves to that account and spends its failure budget.
        #
        # Registration's username validator accepts only ASCII word characters
        # (fullmatch ``^[a-zA-Z0-9_]+$``), so surrounding whitespace can never
        # be part of a stored name: a padded spelling is just another spelling
        # of the same principal. Fold it the same way ``blind_index`` folds
        # e-mail addresses (``.lower().strip()``) before the lookup. Without
        # this, ``" admin "`` took the unknown-user branch on every guess and
        # never reached the account-scoped password budget that bounds
        # distributed guessing from a rotating source pool.
        principal = username.strip() if isinstance(username, str) else username
        row = db.fetch_one(
            "SELECT id, password_hash, totp_secret, totp_secret_encrypted, "
            "totp_enabled, must_setup_otp FROM admin_users WHERE LOWER(username) = LOWER(?)",
            (principal,),
        )
        # Imported early so the unknown-user timing-ballast path below can run
        # a real Argon2 verification before returning.
        import src.utils.encryption as encryption

        if not row:
            # Equalize timing with the found-user path: an unknown admin
            # username must be indistinguishable from a known one with a
            # wrong password. Burn exactly one real Argon2id verification
            # (against a fixed non-matching hash) before failing.
            _burn_dummy_admin_password_verify(password)
            return AdminLoginResult(success=False, error="Invalid credentials")

        if isinstance(row, dict):
            admin_id = row["id"]
            password_hash = row["password_hash"]
            snapshot_secret = row.get("totp_secret") or ""
            snapshot_encrypted_secret = row.get("totp_secret_encrypted") or ""
            totp_enabled = bool(row.get("totp_enabled", 0))
            must_setup_otp = bool(row.get("must_setup_otp", 0))
        else:
            admin_id = row[0]
            password_hash = row[1]
            snapshot_secret = (row[2] or "") if len(row) > 2 else ""
            snapshot_encrypted_secret = (row[3] or "") if len(row) > 3 else ""
            totp_enabled = bool(row[4]) if len(row) > 4 else False
            must_setup_otp = bool(row[5]) if len(row) > 5 else False

        # Passwords stored outside Argon2 are legacy credentials and are not
        # accepted. This prevents a leaked unsalted digest from becoming a
        # usable login credential. A peppered hash stores its Argon2 PHC inside
        # the envelope, so the check unwraps it first (see
        # _stored_hash_is_argon2).
        if not _stored_hash_is_argon2(password_hash):
            import utils.logger as auth_logger

            auth_logger.critical(
                "Refusing admin login for %s: password hash is not Argon2id",
                admin_id,
            )
            return AdminLoginResult(
                success=False,
                error="Insecure password hash on file; contact operator",
            )

        # Account-scoped budget: the per-IP limit cannot bound a distributed
        # guessing campaign against one admin. Uses the DB-resolved admin id,
        # and denies on limiter faults. Same message as the IP throttle so the
        # two denial reasons are indistinguishable to a caller.
        if not _check_admin_password_budget(admin_id):
            # Budget denial must cost the same Argon2 work as a guess that
            # reaches the real hash, so the throttle state cannot be probed.
            _burn_dummy_admin_password_verify(password)
            return AdminLoginResult(
                success=False,
                error="Too many login attempts. Try again later.",
                rate_limited=True,
            )

        if not encryption.verify_password(password, password_hash):
            return AdminLoginResult(success=False, error="Invalid credentials")

        # A successful password phase clears both failure buckets. Leaving the
        # account-scoped one charged would keep refusing a legitimate admin for
        # the rest of its window after a few stale wrong guesses. OTP
        # verification has its own challenge-bound attempt budget.
        reset_rate_limit(f"admin_login:{_admin_login_principal(ip)}")
        reset_rate_limit(f"admin_login_account:{admin_id}")

        otp_required = admin_config.get("require_otp", True)
        if not otp_required:
            if must_setup_otp:
                db.execute(
                    "UPDATE admin_users SET must_setup_otp = 0 WHERE id = ?",
                    (admin_id,),
                )
            token = self.create_session(admin_id)
            db.execute(
                "UPDATE admin_users SET last_login = ? WHERE id = ?",
                (int(time.time() * 1000), admin_id),
            )
            return AdminLoginResult(
                success=True,
                token=token,
                user_id=admin_id,
                requires_password_change=self.check_password_change_required(admin_id),
            )

        if must_setup_otp or not totp_enabled:
            import pyotp
            from src.utils.encryption import encrypt_data as _encrypt

            secret = pyotp.random_base32()
            qr_uri = pyotp.TOTP(secret).provisioning_uri(
                name=username, issuer_name="Plexichat Admin"
            )
            encrypted_secret = _encrypt(secret, context=f"admin_totp:{admin_id}")
            # SECURITY: the login-path pending-secret install is authorized
            # against the password-verified snapshot read at the top of this
            # call, so bind the write to that exact snapshot (mirrors
            # OTPSetupMixin.begin_otp_setup). Without the CAS a sibling
            # worker that rotates the password (the compromise response),
            # confirms setup, disables OTP, or installs a different pending
            # secret between the verify and this write is silently
            # overwritten, leaving the account on this stale caller's
            # just-minted secret. Fail closed on zero/unreportable rowcount:
            # disclose no secret and mint no challenge.
            from .otp_mixin import _conditional_update_consumed

            cursor = db.execute(
                "UPDATE admin_users SET totp_secret_encrypted = ?, totp_secret = NULL, "
                "must_setup_otp = 1 WHERE id = ? AND COALESCE(password_hash, '') = ? "
                "AND COALESCE(totp_secret_encrypted, '') = ? "
                "AND COALESCE(totp_secret, '') = ? "
                "AND COALESCE(totp_enabled, 0) = ? AND COALESCE(must_setup_otp, 0) = ?",
                (
                    encrypted_secret,
                    admin_id,
                    password_hash or "",
                    snapshot_encrypted_secret,
                    snapshot_secret,
                    1 if totp_enabled else 0,
                    1 if must_setup_otp else 0,
                ),
            )
            if not _conditional_update_consumed(cursor):
                return AdminLoginResult(
                    success=False, error="OTP setup changed concurrently; retry"
                )
            return AdminLoginResult(
                success=True,
                user_id=admin_id,
                requires_otp_setup=True,
                otp_secret=secret,
                otp_qr_uri=qr_uri,
                challenge_token=_create_otp_challenge(admin_id, is_setup=True),
            )

        return AdminLoginResult(
            success=True,
            user_id=admin_id,
            requires_otp_verify=True,
            challenge_token=_create_otp_challenge(admin_id, is_setup=False),
        )


def _seed_default_admin_roles(db, admin_id: int, now: int) -> None:
    """Create the system super-admin role and a delegable standard role.

    ``admin.setup()`` runs in every worker, so two workers can reach this seed
    at the same time on a fresh install. Every write below is therefore an
    atomic create-if-absent: the role name and the assignment pair are
    UNIQUE/PK in the schema, so a racing insert is ignored instead of aborting
    one worker's startup. After a conflicting insert the surviving row is
    re-read so both workers converge on the same role id and the assignment
    never points at a row that lost the race.
    """
    import json
    import utils.logger as logger
    from src.utils.encryption import generate_snowflake_id

    existing = db.fetch_one("SELECT COUNT(*) as c FROM admin_roles")
    count = (
        existing.get("c", 0)
        if isinstance(existing, dict)
        else (existing[0] if existing else 0)
    )

    super_admin = db.fetch_one(
        "SELECT id FROM admin_roles WHERE name = ?", ("super_admin",)
    )
    if super_admin:
        super_admin_id = (
            super_admin.get("id") if isinstance(super_admin, dict) else super_admin[0]
        )
    else:
        db.insert_or_ignore(
            "admin_roles",
            [
                "id",
                "name",
                "description",
                "permissions",
                "created_at",
                "created_by",
                "is_system",
                "position",
            ],
            (
                generate_snowflake_id(),
                "super_admin",
                "Full system access with all permissions",
                json.dumps({"*": True}),
                now,
                admin_id,
                1,
                100,
            ),
        )
        # Another worker may have inserted first. Re-read the winner so the
        # assignment below never points at a row that lost the insert race.
        super_admin = db.fetch_one(
            "SELECT id FROM admin_roles WHERE name = ?", ("super_admin",)
        )
        if not super_admin:
            raise RuntimeError("Failed to seed the super_admin role")
        super_admin_id = (
            super_admin.get("id") if isinstance(super_admin, dict) else super_admin[0]
        )

    # A forced reset deletes the admin row but leaves the system roles in
    # place. Previously the assignment was only written when the roles table
    # was empty, so resetting an existing install recreated ``admin`` with no
    # role at all and every permission-gated endpoint answered 403 while login
    # still succeeded. Always ensure the built-in account is tied to the
    # existing super-admin role. The ON CONFLICT guard keeps this atomic when
    # two workers seed the same account concurrently.
    assigned = db.fetch_one(
        """SELECT 1 AS assigned FROM admin_role_assignments
           WHERE admin_id = ? AND role_id = ?""",
        (admin_id, super_admin_id),
    )
    if not assigned:
        db.execute(
            """INSERT INTO admin_role_assignments (admin_id, role_id, assigned_at, assigned_by)
               VALUES (?, ?, ?, ?) ON CONFLICT (admin_id, role_id) DO NOTHING""",
            (admin_id, super_admin_id, now, admin_id),
        )

    # Keep a non-system role available for delegated administrators. Existing
    # installations may have only the original super_admin seed.
    standard = db.fetch_one(
        "SELECT id FROM admin_roles WHERE name = ?", ("support_admin",)
    )
    if not standard:
        db.insert_or_ignore(
            "admin_roles",
            [
                "id",
                "name",
                "description",
                "permissions",
                "created_at",
                "created_by",
                "is_system",
                "position",
            ],
            (
                generate_snowflake_id(),
                "support_admin",
                "Limited administrative access",
                json.dumps({"admin.read": True, "admin.edit": True}),
                now,
                admin_id,
                0,
                10,
            ),
        )

    if not count:
        logger.info(f"Created default admin roles for admin {admin_id}")
