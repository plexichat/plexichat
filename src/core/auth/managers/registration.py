from typing import Any, Optional, Dict

import sqlite3

import utils.logger as logger

from ..exceptions import (
    AuthError,
    InvalidUsernameError,
    InvalidEmailError,
    WeakPasswordError,
    UserExistsError,
)
from ..models import User, AccountType, AuditEventType
from ..permissions import DEFAULT_USER_PERMISSIONS, permissions_to_json
from ..passwords import (
    validate_password as validate_pwd,
    validate_username,
    validate_email,
)
from ..tokens import create_email_token, is_expired, parse_token, verify_token_hash


from .protocol import AuthManagerProtocol


# RFC 5321/5322 caps a mailbox at 254 characters. ``validate_email`` in
# core.auth.passwords is an unbounded regex, so every entry point that can
# register a user (API, admin provisioning, selftest, internal callers) must
# enforce this structural ceiling itself. Without it, a multi-megabyte
# "email" passes validation and is blind-indexed, encrypted and persisted.
MAX_EMAIL_LENGTH = 254

# DEFAULT_USER_PERMISSIONS is a fixed module-level policy table, so every
# new user is stored with the same permissions JSON. Serialize it once at
# import instead of re-encoding the same dict on each registration request.
_DEFAULT_USER_PERMISSIONS_JSON = permissions_to_json(DEFAULT_USER_PERMISSIONS)


def _require_email_token_issuer_active(db: Any, user_id: Any) -> bool:
    """Return True only when the email-token issuer is a LIVE account.

    The emailed verification link is a bearer credential: whoever holds it can
    flip ``email_verified`` for the issuer named in the token row. The token's
    hash, type, expiry and single-use flag are not an authorization decision on
    their own. Re-read the issuer's LIVE account state from the authoritative
    DB at resolve time and fail closed on a lookup fault, a missing row, a
    locked account or any non-active deletion status, mirroring the invite,
    webhook, OAuth-code, share-link and interaction-token issuer gates.
    """
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return False
    try:
        owner = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (uid,),
        )
    except Exception as exc:
        logger.warning(f"Email-token issuer state lookup failed for {uid}: {exc}")
        return False
    if not owner:
        return False
    if hasattr(owner, "get"):
        locked = owner.get("account_locked")
        status = owner.get("deletion_status")
    else:
        locked = owner[0] if len(owner) > 0 else None
        status = owner[1] if len(owner) > 1 else None
    if bool(locked):
        return False
    if str(status or "active").lower() not in ("active", "none", ""):
        return False
    return True


class RegistrationMixin(AuthManagerProtocol):
    def register(
        self,
        username: str,
        email: str,
        password: str,
        device_info: Optional[Dict[str, str]] = None,
        ip_address: Optional[str] = None,
        age: Optional[int] = None,
        dob: Optional[str] = None,
        is_internal: bool = False,
    ) -> User:
        user_id = self._generate_id()

        accounts_config = self._config.get("accounts", {})
        age_gate_enabled = accounts_config.get("age_gate_enabled", False)
        min_age = accounts_config.get("minimum_age", 13)
        verification_type = accounts_config.get("age_verification_type", "boolean")

        age_verified = 0
        stored_dob = None

        if age_gate_enabled:
            if verification_type == "dob":
                if not dob:
                    raise AuthError("Date of birth is required", "dob")
                if not isinstance(dob, str):
                    # A non-string DOB made strptime raise TypeError (a 500)
                    # instead of a validation error. Every registration entry
                    # point shares this mixin, so fail closed here.
                    raise AuthError("Invalid date format. Use YYYY-MM-DD", "dob")
                try:
                    from datetime import datetime, timezone

                    birth_date = datetime.strptime(dob, "%Y-%m-%d")
                    # strptime accepts non-zero-padded spellings ("2003-5-2").
                    # Require the canonical YYYY-MM-DD form so the value that
                    # is age-checked is the same value persisted/returned and
                    # no malformed-but-accepted string slips through.
                    canonical = (
                        f"{birth_date.year:04d}-"
                        f"{birth_date.month:02d}-"
                        f"{birth_date.day:02d}"
                    )
                    if canonical != dob:
                        raise AuthError("Invalid date format. Use YYYY-MM-DD", "dob")
                    # UTC date so the age gate answers the same day on every
                    # host regardless of each server's local zone.
                    today = datetime.now(timezone.utc)
                    if birth_date.date() > today.date():
                        # A future birth date can never satisfy a sane
                        # minimum age; reject it explicitly rather than
                        # relying on a negative computed age.
                        raise AuthError("Invalid date of birth", "dob")
                    calc_age = (
                        today.year
                        - birth_date.year
                        - (
                            (today.month, today.day)
                            < (birth_date.month, birth_date.day)
                        )
                    )
                    if calc_age < min_age:
                        raise AuthError(
                            f"Minimum age requirement not met ({min_age})", "age"
                        )
                    age_verified = 1
                    stored_dob = self.crypto.encrypt_data(dob, context=str(user_id))
                except ValueError:
                    raise AuthError("Invalid date format. Use YYYY-MM-DD", "dob")
            else:
                if age is not None:
                    # ``age`` is caller-supplied at every entry point (REST,
                    # OAuth, admin/internal helpers). A coercible non-int such
                    # as float('nan') compares >= minimum_age, so the old code
                    # set age_verified=1 and let an underage caller through the
                    # gate; strings/bools raised TypeError or were misread.
                    # Require a genuine integer and fail closed otherwise.
                    if isinstance(age, bool) or not isinstance(age, int):
                        raise AuthError("Invalid age", "age")
                    if age < min_age:
                        raise AuthError(
                            f"Minimum age requirement not met ({min_age})", "age"
                        )
                    age_verified = 1
                else:
                    raise AuthError("Age is required", "age")

        valid, issues = validate_username(username)
        if not valid:
            raise InvalidUsernameError(f"Invalid: {issues}", issues)

        if not is_internal:
            blocked, reason = self.blacklist.is_blocked(username)
            if blocked:
                raise InvalidUsernameError(
                    f"Username is blocked: {reason}", [reason or "Blocked"]
                )

        if not isinstance(email, str) or len(email) > MAX_EMAIL_LENGTH:
            raise InvalidEmailError("Invalid email")
        if not validate_email(email):
            raise InvalidEmailError("Invalid email")

        pwd_val = validate_pwd(password)
        if not pwd_val.valid:
            raise WeakPasswordError(f"Weak: {pwd_val.issues}", pwd_val.issues)

        if self._db.fetch_one(
            "SELECT id FROM auth_users WHERE LOWER(username) = LOWER(?)", (username,)
        ):
            raise UserExistsError("Registration failed", "username")

        email_index = self.crypto.blind_index(email, "user_email")
        if self._db.fetch_one(
            "SELECT id FROM auth_users WHERE email_index = ?", (email_index,)
        ):
            raise UserExistsError("Registration failed", "email")

        # Enforce the license "max_users" limit (only when a finite cap is set).
        # Free tier has no cap by design; a licensed instance whose cap cannot
        # be evaluated must fail closed instead of admitting unlimited users.
        try:
            from utils.licensing import (
                get_license_limit,
                is_free_tier,
                is_limit_enforced,
            )

            if not is_free_tier():
                _user_cap = get_license_limit("max_users", default=-1)
                if is_limit_enforced(_user_cap):
                    _row = self._db.fetch_one("SELECT COUNT(*) AS c FROM auth_users")
                    _count = int(_row["c"]) if _row else 0
                    if _count >= _user_cap:
                        raise AuthError(
                            f"Registration limit reached: this instance permits a "
                            f"maximum of {_user_cap} users.",
                            "user_limit",
                        )
        except (RuntimeError, ImportError):
            # Fail CLOSED: an uninitialised license manager or a missing
            # licensing module used to be swallowed here, dropping *every*
            # user-count cap and letting a licensed instance register unlimited
            # users. Free tier short-circuits above before a cap is evaluated,
            # so this handler only runs when a licensed cap was expected but
            # could not be verified. Deny in that case.
            raise AuthError(
                "Registration limit could not be verified; registration is "
                "temporarily unavailable.",
                "user_limit",
            )

        now = self._get_timestamp()
        email_encrypted = self.crypto.encrypt_data(email, context=str(user_id))
        password_hash = self.crypto.hash_password(password)
        require_ver = accounts_config.get("require_email_verification", False)

        # M4: the SELECT checks above are a fast path only - two concurrent
        # registrations can both pass them. The DB constraints (UNIQUE on
        # username / email index) are the real backstop; surface the race as
        # a 409-style UserExistsError instead of an unhandled IntegrityError
        # that bubbles up as a 500.
        try:
            self._db.execute(
                "INSERT INTO auth_users (id, account_type, username, email_index, email_encrypted, password_hash, permissions, created_at, updated_at, email_verified, age_verified, date_of_birth) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    user_id,
                    AccountType.USER.value,
                    username,
                    email_index,
                    email_encrypted,
                    password_hash,
                    _DEFAULT_USER_PERMISSIONS_JSON,
                    now,
                    now,
                    1 if not require_ver else 0,
                    age_verified,
                    stored_dob,
                ),
            )
        except Exception as e:
            msg = str(e).upper()
            unique_markers = (
                "UNIQUE",
                "DUPLICATE KEY",
                "UNIQUE_VIOLATION",
                "23505",
            )
            if isinstance(e, sqlite3.IntegrityError) or any(
                marker in msg for marker in unique_markers
            ):
                raise UserExistsError("Registration failed", "username_or_email") from e
            raise

        if ip_address:
            self._track_ip(user_id, ip_address)
        if device_info:
            self._track_device(user_id, device_info)
        self._log_audit(AuditEventType.REGISTER, user_id, True, ip_address)

        if require_ver and self.email_sender:
            self._send_verification_email(user_id, email)

        return User(
            id=user_id,
            account_type=AccountType.USER,
            username=username,
            email=email,
            permissions=DEFAULT_USER_PERMISSIONS.copy(),
            created_at=now,
            updated_at=now,
            email_verified=not require_ver,
            age_verified=bool(age_verified),
            date_of_birth=dob
            if (age_gate_enabled and verification_type == "dob")
            else None,
        )

    @staticmethod
    def _token_field(rec, name: str, pos: int):
        # fetch_one() normalizes to dict, but tolerate tuple/sqlite3.Row
        # shapes so a driver change cannot turn into a KeyError/500.
        if isinstance(rec, dict):
            return rec.get(name)
        if isinstance(rec, (tuple, list)):
            try:
                return rec[pos]
            except IndexError:
                return None
        try:
            return rec[name]
        except (KeyError, IndexError, TypeError):
            return None

    def _audit_failed_email_verification(self, user_id: Optional[int]) -> None:
        """Record a rejected email-verification attempt.

        The public route collapses every refusal into one uniform 400 and only
        emitted a log line, so a brute-forced, replayed or tampered token left
        no operator-trail row even though the success path and every other
        auth outcome are recorded. Emit a failed EMAIL_VERIFIED row with a
        fixed reason only: no submitted token and no raw IP in the encrypted
        details. The public response is unchanged, so this operator-only row
        cannot become an account-existence oracle.
        """
        self._log_audit(
            AuditEventType.EMAIL_VERIFIED,
            user_id,
            False,
            details={"reason": "email_verification_failed"},
        )

    def verify_email(self, token: str) -> bool:
        parsed = parse_token(token)
        if not parsed or parsed["token_type"] != "email":
            self._audit_failed_email_verification(None)
            return False
        rec = self._db.fetch_one(
            "SELECT * FROM auth_email_tokens WHERE id = ?", (parsed["id"],)
        )
        if not rec:
            self._audit_failed_email_verification(None)
            return False
        # Column order of SELECT *: id(0), user_id(1), token_hash(2),
        # token_type(3), expires_at(4), used(5), created_at(6).
        used = self._token_field(rec, "used", 5)
        expires_at = self._token_field(rec, "expires_at", 4)
        token_type = self._token_field(rec, "token_type", 3)
        token_hash = self._token_field(rec, "token_hash", 2)
        rec_id = self._token_field(rec, "id", 0)
        user_id = self._token_field(rec, "user_id", 1)
        now = self._get_timestamp()
        # Fail closed on the stored expiry exactly like reset_password: a raw
        # ``<`` comparison treats a corrupt, units-mismatched (seconds instead
        # of ms), non-numeric, or out-of-range (beyond the year-2100 ceiling)
        # expiry as "not yet expired", turning a 24h verification link into a
        # permanent account-verification credential. Route it through
        # ``is_expired`` (bounded, fail-closed parse) instead.
        if used or is_expired(expires_at, now):
            self._audit_failed_email_verification(user_id)
            return False
        if token_type != "verify_email":
            self._audit_failed_email_verification(user_id)
            return False
        if not verify_token_hash(parsed["secret"], token_hash or ""):
            self._audit_failed_email_verification(user_id)
            return False

        # The token's own gates above are not an authorization decision on
        # their own: re-check the issuer's LIVE account state at resolve time
        # and fail closed on a locked / frozen / missing issuer or a state
        # lookup fault. The admin status-toggle writes ``account_locked = 1``
        # and the deletion-freeze writes ``deletion_status = 'frozen'`` straight
        # into ``auth_users``; the freeze leaves outstanding verify-email links
        # live, so without this gate a link minted while the issuer was active
        # keeps flipping ``email_verified`` on a disabled / being-deleted
        # account on every worker.
        if not _require_email_token_issuer_active(self._db, user_id):
            self._audit_failed_email_verification(user_id)
            return False

        # M3: atomic single-use consumption. The SELECT above is only a
        # fast-path validity check; the conditional UPDATE is authoritative.
        # Concurrent replays both pass the SELECT but only one UPDATE finds
        # an unconsumed, unexpired row (rowcount 1). All other outcomes
        # (already-used/invalid/expired/type-changed) yield rowcount 0 and
        # fail closed without marking the user verified.
        #
        # The expiry predicate of the authoritative write must be evaluated
        # against the clock at the moment of the write, not the ``now``
        # snapshot captured for the validity SELECT above. Reusing the stale
        # snapshot lets a token that expires between validation and the write
        # still be redeemed (the same TOCTOU class as invite redemption).
        # Re-read the clock here so the guarded UPDATE fails closed if the
        # token is no longer live when the consumption lands.
        consume_now = self._get_timestamp()
        # Strict ``>`` (not ``>=``): ``is_expired`` treats ``expires_at <= now``
        # as expired, so a token whose expiry lands exactly on the write-time
        # clock is already dead. ``>=`` would redeem it at that boundary,
        # matching neither the fail-closed expiry check nor the ``>`` predicate
        # used by password reset and invite redemption.
        #
        # M3b: consuming the token and flipping ``email_verified`` used to be
        # two autocommitted statements (SQLite runs with isolation_level=None,
        # so execute() commits each one). An ``update_user(email=B)`` landing
        # between them retired the token and set email_verified=0, then the
        # second write marked the NEW address verified with a token minted for
        # the OLD one. Do both writes in ONE transaction, and read the address
        # blind index inside it so the verification write is guarded by the
        # address the token was minted for: any address change that lands
        # before the guarded UPDATE changes email_index and makes it match no
        # row (rowcount 0), which fails closed.
        # Email-change verification race (SEC-ZB446 / M3b): the token row
        # carries only a user id, not the address it was mailed to, and
        # update_user()'s token retirement / email_index change /
        # email_verified demotion are separate autocommitted statements.
        # The single transaction + address-bound flip below is the shared
        # fix from both branches; any address change that landed after the
        # read below changes email_index, so the flip matches no row and
        # rolls back instead of verifying an unproven address.
        #
        # Read the address binding BEFORE opening the transaction. SQLite's
        # deferred BEGIN promotes a reader to a writer at the first write; if
        # another caller committed between our read and that write the promotion
        # fails with SQLITE_BUSY_SNAPSHOT and the busy timeout cannot help.
        # Reading outside the transaction keeps the consume below the first
        # write, so concurrent verifies serialize normally. A concurrent address
        # change between this read and the guarded UPDATE still fails closed
        # (rowcount 0), which is the desired outcome.
        row = self._db.fetch_one(
            "SELECT email_index FROM auth_users WHERE id = ?", (user_id,)
        )
        if not row or not row.get("email_index"):
            self._audit_failed_email_verification(user_id)
            return False
        email_index = row["email_index"]

        self._db.begin_transaction()
        try:
            cursor = self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE id = ? AND used = 0 AND token_type = 'verify_email' "
                "AND expires_at > ?",
                (rec_id, consume_now),
            )
            try:
                rowcount = getattr(cursor, "rowcount", 0)
            finally:
                try:
                    cursor.close()
                except Exception as exc:
                    logger.debug(f"registration cursor close failed: {exc}")
            if rowcount != 1:
                self._db.rollback()
                self._audit_failed_email_verification(user_id)
                return False

            # ``auth_email_tokens`` has no address column (token_hash is just
            # sha256(secret)), so the blind index read above is the binding:
            # update_user() retires every outstanding token atomically with an
            # address change, meaning a still-live token's address is the one
            # on file. The guard makes the binding explicit and load bearing.
            verified_cursor = self._db.execute(
                "UPDATE auth_users SET email_verified = 1 "
                "WHERE id = ? AND email_index = ?",
                (user_id, email_index),
            )
            try:
                verified_rowcount = getattr(verified_cursor, "rowcount", 0)
            finally:
                try:
                    verified_cursor.close()
                except Exception as exc:
                    logger.debug(f"registration cursor close failed: {exc}")
            if verified_rowcount != 1:
                self._db.rollback()
                self._audit_failed_email_verification(user_id)
                return False

            self._db.commit()
        except Exception:
            if self._db.in_transaction:
                self._db.rollback()
            raise

        self._log_audit(AuditEventType.EMAIL_VERIFIED, user_id, True)
        return True

    def resend_verification(self, email: str) -> bool:
        email_index = self.crypto.blind_index(email, "user_email")
        row = self._db.fetch_one(
            "SELECT id, email_verified FROM auth_users WHERE email_index = ?",
            (email_index,),
        )
        if not row or row["email_verified"]:
            # Equalize timing with the found-user path: the response body is
            # uniform, so a silent early return would otherwise let an attacker
            # enumerate addresses by response time (the found path pays for a
            # throttle query, token generation, two DB writes and an email send).
            self.crypto.verify_password("x", self._dummy_password_hash)
            return True
        # Per-email throttle: the resend route is public, so without a cap a
        # single address can be mail-bombed by replaying the request. Mirror
        # the reset-password throttle and keep the response identical (the
        # route never reports whether the address exists) so enumeration safety
        # is preserved. The count spans all tokens minted in the window,
        # including consumed ones, so re-issuing cannot reset the budget.
        recent = self._db.fetch_one(
            "SELECT COUNT(*) as cnt FROM auth_email_tokens "
            "WHERE user_id = ? AND token_type = 'verify_email' "
            "AND created_at > ?",
            (row["id"], self._get_timestamp() - 3600 * 1000),
        )
        if recent and recent["cnt"] >= 3:
            # A throttled resend is a security-relevant refusal (mail-bomb
            # abuse on a public route). Record it in the encrypted audit sink
            # with a fixed reason only: never the submitted email and no raw
            # IP. The user id is safe here because the HTTP response stays
            # uniform -- the row is operator-only and cannot become an
            # account-existence oracle. The public result is unchanged.
            self._log_audit(
                AuditEventType.EMAIL_VERIFICATION_REQUEST,
                row["id"],
                False,
                details={"reason": "per_email_resend_throttle"},
            )
            # The throttle is only reached for an address that exists, but it
            # is still a silent early return on an enumeration-safe endpoint:
            # without the ballast, a capped address answers faster than a
            # nonexistent one (which pays the dummy KDF above), turning the
            # cap itself into an account-existence oracle after three probes.
            self.crypto.verify_password("x", self._dummy_password_hash)
            return True
        return self._send_verification_email(row["id"], email)

    def _email_on_file(self, user_id: int) -> Optional[str]:
        """Return the account's stored email address, or ``None``.

        Blind indexes are case-folded (``str.lower().strip()``), so the string
        a caller submits is only a lookup key: it can be a case variant of the
        account's real mailbox. Every mail must be addressed to the decrypted
        address stored for the account, never to that request string -- a
        case-sensitive local part would otherwise deliver another account's
        verification/reset token to the variant mailbox. Fail closed: an
        unreadable or undecryptable row yields no deliverable address.
        """
        row = self._db.fetch_one(
            "SELECT email_encrypted FROM auth_users WHERE id = ?", (user_id,)
        )
        if not row or not row["email_encrypted"]:
            return None
        try:
            return self.crypto.decrypt_data(
                row["email_encrypted"], context=str(user_id)
            )
        except Exception as exc:
            logger.error(f"Stored email for user {user_id} is unreadable: {exc}")
            return None

    def _send_verification_email(self, user_id: int, email: str) -> bool:
        if not self.email_sender:
            return False
        # ``email`` is only the caller's snapshot/lookup key; deliver to the
        # address on file (see _email_on_file) so the recipient is always the
        # account's own mailbox. A stale caller (the address already moved)
        # still fails closed: only a case variant of the SAME mailbox -- equal
        # blind index -- may be retargeted to the stored spelling.
        stored_email = self._email_on_file(user_id)
        if not stored_email or self.crypto.blind_index(
            stored_email, "user_email"
        ) != self.crypto.blind_index(email, "user_email"):
            return False
        email = stored_email
        tid = self._generate_id()
        token, token_hash = create_email_token(tid)
        # ``_get_timestamp()`` is MILLISECONDS; expires_at must therefore be
        # now + 24h * 3600 s/h * 1000 ms/s. (86-seconds bug when the day was
        # encoded as 86400 raw.)
        now = self._get_timestamp()
        # The token row carries only a user id, never the address it was
        # mailed to, so verification trusts whatever address is on file at
        # resolve time. ``email`` is the caller's snapshot read before this
        # mint: a concurrent address change can commit in between, and the
        # stale token would then mark the NEW (never proved) address
        # verified. Bind the mint to the authoritative blind index on file --
        # the INSERT is conditional on it -- and hold the supersede and the
        # insert in ONE transaction so a failed binding rolls back instead of
        # destroying the token the winning address change just minted.
        email_index = self.crypto.blind_index(email, "user_email")
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            # Keep exactly one live verification token per user. Re-issuing (a
            # resend, or a fresh token after an address change) must invalidate
            # earlier tokens so a stale one cannot be replayed later — notably
            # after the account's address has moved to a value the holder never
            # proved they control. Reset-password tokens use the same table but a
            # different token_type and are intentionally not touched here.
            self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE user_id = ? AND token_type = 'verify_email' AND used = 0",
                (user_id,),
            )
            cursor = self._db.execute(
                "INSERT INTO auth_email_tokens (id, user_id, token_hash, token_type, created_at, expires_at) "
                "SELECT ?, ?, ?, 'verify_email', ?, ? "
                "WHERE EXISTS (SELECT 1 FROM auth_users WHERE id = ? AND email_index = ?)",
                (
                    tid,
                    user_id,
                    token_hash,
                    now,
                    now + 86400 * 1000,
                    user_id,
                    email_index,
                ),
            )
            rowcount = getattr(cursor, "rowcount", None)
            try:
                cursor.close()
            except Exception as exc:
                logger.debug(f"registration cursor close failed: {exc}")
            # An unknown rowcount (None/-1/bool) is not proof that the address
            # binding matched, so fail closed exactly like reset_password's
            # single-use claim.
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                if supports_txn:
                    self._db.rollback()
                return False
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn and getattr(self._db, "in_transaction", False):
                self._db.rollback()
            raise
        try:
            self.email_sender.send(
                email, "Verify Email", f"Verification Token: {token}"
            )
            return True
        except Exception as e:
            logger.error(f"Email failed: {e}")
            return False
