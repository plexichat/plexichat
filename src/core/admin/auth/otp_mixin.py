"""
OTP verification mixin providing verify_otp_setup and verify_otp.
"""

import json
import re
import secrets
import time

import pyotp

from typing import Any

from .dataclasses import AdminLoginResult
from .helpers import (
    _consume_otp_challenge,
    _validate_otp_challenge,
    _check_otp_attempt_limit,
    _otp_challenge_fingerprint,
)
from .session_mixin import SessionMixin
from .password_mixin import PasswordMixin
from src.core.security.secrets import constant_time_compare


# A correct password mints a fresh, single-use OTP challenge on every login,
# and the successful password phase resets the IP login bucket. Bounding
# guesses per challenge alone therefore does not bound guesses per account:
# an attacker holding only the password can request unlimited challenges and
# try one code against each. Every OTP verification entry point (setup, login,
# and disable) shares this account-scoped budget so rotating challenges or
# switching flows cannot extend it.
ADMIN_OTP_MAX_ATTEMPTS = 5
ADMIN_OTP_WINDOW_SECONDS = 900

# pyotp's verifier NFKC-normalises its input before comparing, so a fullwidth
# spelling of a TOTP code (e.g. "１２３４５６") verifies for the same secret as
# the ASCII spelling. The single-use replay guard stores and compares the raw
# presented code, so a homoglyph of an already-consumed code skipped both the
# reuse pre-check and the conditional claim and minted a second session.
# Pin TOTP codes to the canonical ASCII grammar the authenticator emits, as
# ``src.core.auth.totp.verify_totp_code`` already does for user-facing 2FA.
# Backup codes are handled by the separate branch below and keep their
# XXXX-XXXX hex grammar.
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")


# pyotp is verified with valid_window=1 below, so the codes of three adjacent
# 30-second steps are accepted at any instant. ``otp_last_used_code`` only
# refuses the exact code already consumed: a different code from the same
# window can authorize a second step-up (another login, or a login and a 2FA
# disable) with one credential window. ``otp_last_used_at`` is written on every
# successful use but was never read, so the accepted window was never consumed.
# Treat one accepted window as one credential: refuse a claim while the previous
# use is younger than the full window. Mirrors the whole-window claim of
# ``src.core.auth.totp.verify_totp_code``.
ADMIN_TOTP_INTERVAL_SECONDS = 30
ADMIN_TOTP_VALID_WINDOW = 1
ADMIN_TOTP_WINDOW_MS = (
    (2 * ADMIN_TOTP_VALID_WINDOW + 1) * ADMIN_TOTP_INTERVAL_SECONDS * 1000
)


def _admin_totp_window_floor_ms(now_ms: int) -> int:
    """Oldest ``otp_last_used_at`` value that still shares the accepted window."""
    return int(now_ms) - ADMIN_TOTP_WINDOW_MS


def _conditional_update_consumed(cursor: Any) -> bool:
    """True only when a conditional UPDATE affirmatively matched one row.

    A DB-API driver may report ``None`` or ``-1`` when it cannot determine the
    affected-row count. Neither means "the row was updated", so a guard built
    on ``rowcount == 0`` (or on truthiness) would let a stale OTP decision
    overwrite a credential rotated between the verification read and the write.
    ``bool`` is excluded explicitly because it is an ``int`` subclass but is
    never a row count.
    """
    rowcount = getattr(cursor, "rowcount", None)
    return (
        isinstance(rowcount, int) and not isinstance(rowcount, bool) and rowcount >= 1
    )


def _is_canonical_totp_code(code: Any) -> bool:
    """Whether ``code`` is an ASCII-digit TOTP code (fail closed otherwise)."""
    return isinstance(code, str) and bool(_ASCII_DIGITS_RE.fullmatch(code))


def _revoke_sessions_on_admin_otp_replay(db: Any, admin_id: int) -> None:
    """Revoke the derived admin-session family after an authenticated replay.

    A successful admin OTP verification mints a fresh bearer session in
    ``admin_sessions``. With ``valid_window=1`` the consumed TOTP code is still
    a live authentication secret for the remainder of its window, so presenting
    it a second time means the credential leaked. Every admin session derived
    from the first redemption must die with it, just as ``complete_2fa``
    revokes the user session family on a consumed challenge replay.

    This helper is only called after the presented code has been verified as a
    currently-valid TOTP for this admin. A wrong secret therefore fails before
    any revocation and cannot be used as an admin-wide logout primitive.
    """
    try:
        db.execute("DELETE FROM admin_sessions WHERE admin_id = ?", (admin_id,))
    except Exception as exc:
        # Fail loud: a revocation failure must not silently leave the
        # replay-derived admin session family live.
        import utils.logger as logger

        logger.warning(
            f"Failed to revoke admin sessions on OTP replay for {admin_id}: {exc}",
            exc_info=True,
        )


def _check_admin_otp_budget(admin_id: int) -> bool:
    """Consume one account-wide OTP guess, independent of the challenge token."""
    return _check_otp_attempt_limit(
        f"admin_otp_account:{admin_id}",
        max_attempts=ADMIN_OTP_MAX_ATTEMPTS,
        window_seconds=ADMIN_OTP_WINDOW_SECONDS,
    )


def _same_otp_code(last_code: Any, presented_code: Any) -> bool:
    """Whether a presented OTP equals the code recorded as last used.

    The last-used code is still a live secret for the length of TOTP's
    ``valid_window=1`` (±30s): it can authenticate until its window closes,
    which is exactly why the reuse guard exists. Comparing it with ``==``
    short-circuits at the first differing character and leaks a prefix oracle
    to a timing observer. Route string comparisons through the shared
    constant-time helper, matching the backup-code path below. Malformed
    (non-string) values fail closed instead of taking a short-circuit ``==``
    fallback, which would leak a prefix oracle for a still-live secret.
    """
    if not isinstance(last_code, str) or not isinstance(presented_code, str):
        return False
    # Route through the shared choke point (the same helper the backup-code
    # paths below use): it encodes both operands to UTF-8 bytes before the
    # constant-time compare, so malformed/non-string values fail closed here
    # instead of falling back to a short-circuit ``==``.
    return constant_time_compare(last_code, presented_code)


class OTPMixin(SessionMixin, PasswordMixin):
    _db: Any

    """OTP setup and verification."""

    def verify_otp_setup(
        self, admin_id: int, code: str, challenge_token: str
    ) -> AdminLoginResult:
        """Verify OTP code during setup."""
        if not _validate_otp_challenge(challenge_token, admin_id, is_setup=True):
            return AdminLoginResult(
                success=False, error="Invalid or expired OTP challenge"
            )
        if not isinstance(code, str):
            return AdminLoginResult(success=False, error="Invalid OTP code")
        # Account-scoped budget first: a new challenge must not restore the
        # guesses already spent against this admin in another flow.
        if not _check_admin_otp_budget(admin_id):
            _consume_otp_challenge(challenge_token)
            return AdminLoginResult(success=False, error="Too many OTP attempts")
        # Scope the per-challenge budget to a one-way fingerprint: the raw
        # challenge token is a live credential and must never become a
        # rate-limit/cache key visible to cache operators.
        if not _check_otp_attempt_limit(_otp_challenge_fingerprint(challenge_token)):
            _consume_otp_challenge(challenge_token)
            return AdminLoginResult(success=False, error="Too many OTP attempts")
        # OTP challenges are single-attempt credentials. Consuming the
        # challenge before verification prevents a failed code from leaving
        # a reusable five-minute guessing window; callers can start a fresh
        # challenge after correcting the code.
        _consume_otp_challenge(challenge_token)

        db = self._db
        # Read the whole admin_users row in one round trip: the TOTP secret and
        # the last-used-code reuse guard live on the same row we already pay to
        # read. Two separate SELECTs per verification were pure overhead on the
        # admin login hot path. The single-use guarantee below is an atomic
        # conditional UPDATE keyed on the presented code -- not on anything
        # read here -- so fetching both columns in one snapshot cannot weaken it.
        row = db.fetch_one(
            "SELECT totp_secret, totp_secret_encrypted, otp_last_used_code "
            "FROM admin_users WHERE id = ?",
            (admin_id,),
        )
        if not row:
            return AdminLoginResult(success=False, error="Admin user not found")
        encrypted_secret = (
            row.get("totp_secret_encrypted")
            if isinstance(row, dict)
            else (row[1] if len(row) > 1 else None)
        )
        plaintext_secret = row.get("totp_secret") if isinstance(row, dict) else row[0]
        last_code = (
            row.get("otp_last_used_code")
            if isinstance(row, dict)
            else (row[2] if len(row) > 2 else None)
        )
        secret = None
        if encrypted_secret:
            try:
                from src.utils.encryption import decrypt_data as _decrypt

                secret = _decrypt(encrypted_secret, context=f"admin_totp:{admin_id}")
            except Exception:
                # Do not fall back to a plaintext secret when decryption fails;
                # a crypto failure must fail closed rather than silently
                # downgrading OTP protection.
                return AdminLoginResult(success=False, error="OTP unavailable")
        else:
            secret = plaintext_secret
        if not secret:
            return AdminLoginResult(success=False, error="OTP not configured")

        # Verify the secret BEFORE interpreting a reuse. Only a code that is
        # still a valid TOTP for this admin can constitute an authenticated
        # replay; a wrong code never reaches the family revocation below.
        totp_ok = _is_canonical_totp_code(code) and bool(
            pyotp.TOTP(secret).verify(code, valid_window=1)
        )
        if _same_otp_code(last_code, code):
            if totp_ok:
                _revoke_sessions_on_admin_otp_replay(db, admin_id)
            return AdminLoginResult(
                success=False, error="Code already used — wait for next code"
            )

        if not totp_ok:
            return AdminLoginResult(success=False, error="Invalid OTP code")

        # SECURITY: the single-use window claim and the enable +
        # backup-code install below are ONE credential transition
        # authorized against the verified snapshot read above. They used
        # to autocommit one by one, so a sibling rotating the secret
        # between the claim and the enable CAS (the claim still matching
        # the snapshot) left the refused caller's otp_last_used_code/at
        # claim persisted on the rotated row. Hold both writes in one
        # transaction and roll back on any refusal, mirroring
        # disable_otp. Fall back to legacy autocommit only for DB
        # doubles/drivers without transaction control.
        supports_txn = (
            hasattr(db, "begin_transaction")
            and hasattr(db, "commit")
            and hasattr(db, "rollback")
        )
        if supports_txn:
            db.begin_transaction()

        def _rollback_setup() -> None:
            if supports_txn:
                try:
                    db.rollback()
                except Exception:
                    # Best-effort cleanup only; the transaction mixin
                    # discards a connection whose rollback failed.
                    pass

        try:
            now_ms = int(time.time() * 1000)
            # Single-use claim. The code CAS alone is not the whole credential: the
            # same accepted window holds three codes, and the secret the code was
            # verified against can be rotated by a sibling worker between the read
            # above and this write. Consume the window and re-assert the verified
            # secret so a stale decision can never claim a new credential.
            # Re-assert BOTH secret columns of the snapshot (mirroring
            # begin_otp_setup / regenerate_backup_codes): a legacy row whose
            # pending secret sits in the plaintext column (encrypted empty)
            # rotated to a different plaintext secret is not caught by the
            # encrypted predicate alone. The encrypted predicate stays last so
            # existing fake-DB doubles keyed on the final parameter keep working.
            cursor = db.execute(
                "UPDATE admin_users SET otp_last_used_code = ?, otp_last_used_at = ? "
                "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                "AND (otp_last_used_code IS NULL OR otp_last_used_code <> ?) "
                "AND (otp_last_used_at IS NULL OR otp_last_used_at <= ?) "
                "AND COALESCE(totp_secret_encrypted, '') = ?",
                (
                    code,
                    now_ms,
                    admin_id,
                    plaintext_secret or "",
                    code,
                    _admin_totp_window_floor_ms(now_ms),
                    encrypted_secret or "",
                ),
            )
            if getattr(cursor, "rowcount", 0) != 1:
                # Another request won the single-use claim with the same verified
                # code (or the same window): an authenticated replay. Roll the
                # (empty) claim transaction back first, then revoke the derived
                # admin session family just as the explicit reuse branch does.
                _rollback_setup()
                _revoke_sessions_on_admin_otp_replay(db, admin_id)
                return AdminLoginResult(
                    success=False, error="Code already used — wait for next code"
                )
            from src.core.auth.totp import hash_backup_codes as _hash_backup_codes

            # Backup codes are single-use: a duplicated code would hash to two
            # identical digests, and consuming one copy would leave the other
            # redeemable. Mint distinct codes only (bounded retries fail closed
            # rather than looping on a broken RNG).
            backup_codes: list[str] = []
            _seen_backup_codes: set[str] = set()
            _backup_code_attempts = 0
            while len(backup_codes) < 10:
                _backup_code_attempts += 1
                if _backup_code_attempts > 1000:
                    _rollback_setup()
                    return AdminLoginResult(success=False, error="OTP unavailable")
                _candidate = secrets.token_hex(4).upper()
                if _candidate in _seen_backup_codes:
                    continue
                _seen_backup_codes.add(_candidate)
                backup_codes.append(_candidate)
            hashed_codes = _hash_backup_codes(backup_codes)
            # Enabling OTP and installing its recovery codes is ONE credential
            # transition, bound to the exact secret snapshot verified above: a
            # concurrent re-enrolment must not be enabled (or have its recovery
            # codes replaced) by this stale decision. Bind BOTH secret columns
            # of the verified snapshot (see the claim above): on a legacy
            # plaintext-secret row, rotating only ``totp_secret`` left the
            # encrypted predicate (``'' = ''``) satisfied, so this stale caller
            # enabled OTP and installed its recovery codes over the new pending
            # secret -- and minted a session. The encrypted predicate stays
            # last for the same fake-DB compatibility.
            cursor = db.execute(
                "UPDATE admin_users SET totp_enabled = 1, must_setup_otp = 0, "
                "backup_codes = NULL, backup_codes_hash = ? "
                "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                "AND COALESCE(totp_secret_encrypted, '') = ?",
                (
                    json.dumps(hashed_codes),
                    admin_id,
                    plaintext_secret or "",
                    encrypted_secret or "",
                ),
            )
            if not _conditional_update_consumed(cursor):
                # Lost the enable CAS: roll the window claim back with it so
                # a refused setup leaves no claim persisted on the rotated
                # row.
                _rollback_setup()
                return AdminLoginResult(
                    success=False, error="OTP setup changed concurrently; retry"
                )
            if supports_txn:
                db.commit()
        except Exception:
            _rollback_setup()
            raise
        _consume_otp_challenge(challenge_token)

        requires_password_change = self.check_password_change_required(admin_id)

        return AdminLoginResult(
            success=True,
            token=self.create_session(admin_id),
            user_id=admin_id,
            requires_password_change=requires_password_change,
        )

    def verify_otp(
        self, admin_id: int, code: str, challenge_token: str
    ) -> AdminLoginResult:
        """Verify OTP code for login."""
        if not _validate_otp_challenge(challenge_token, admin_id, is_setup=False):
            return AdminLoginResult(
                success=False, error="Invalid or expired OTP challenge"
            )
        if not isinstance(code, str):
            return AdminLoginResult(success=False, error="Invalid OTP code")
        # Account-scoped budget first: a fresh challenge obtained by another
        # password phase must not restore the account's exhausted guess budget.
        if not _check_admin_otp_budget(admin_id):
            _consume_otp_challenge(challenge_token)
            return AdminLoginResult(success=False, error="Too many OTP attempts")
        # Scope the per-challenge budget to a one-way fingerprint: the raw
        # challenge token is a live credential and must never become a
        # rate-limit/cache key visible to cache operators.
        if not _check_otp_attempt_limit(_otp_challenge_fingerprint(challenge_token)):
            _consume_otp_challenge(challenge_token)
            return AdminLoginResult(success=False, error="Too many OTP attempts")
        # OTP challenges are single-attempt credentials. Consuming the
        # challenge before verification prevents a failed code from leaving
        # a reusable five-minute guessing window; callers can start a fresh
        # challenge after correcting the code.
        _consume_otp_challenge(challenge_token)

        db = self._db
        # One round trip for the whole admin_users row (see verify_otp_setup).
        # The secret, backup codes and the reuse guard are all columns of the
        # same row; the atomic CAS below is the single-use authority.
        row = db.fetch_one(
            "SELECT totp_secret, totp_secret_encrypted, backup_codes, "
            "backup_codes_hash, otp_last_used_code "
            "FROM admin_users WHERE id = ?",
            (admin_id,),
        )
        if not row:
            return AdminLoginResult(success=False, error="Admin user not found")
        if isinstance(row, dict):
            encrypted_secret = row.get("totp_secret_encrypted")
            plaintext_secret = row.get("totp_secret")
            backup_codes_plaintext = row.get("backup_codes")
            backup_codes_hashed = row.get("backup_codes_hash")
            last_code = row.get("otp_last_used_code")
        else:
            encrypted_secret = row[1] if len(row) > 1 else None
            plaintext_secret = row[0]
            backup_codes_plaintext = row[2] if len(row) > 2 else None
            backup_codes_hashed = row[3] if len(row) > 3 else None
            last_code = row[4] if len(row) > 4 else None

        secret = None
        if encrypted_secret:
            try:
                from src.utils.encryption import decrypt_data as _decrypt

                secret = _decrypt(encrypted_secret, context=f"admin_totp:{admin_id}")
            except Exception:
                # Do not fall back to a plaintext secret when decryption fails;
                # a crypto failure must fail closed rather than silently
                # downgrading OTP protection.
                return AdminLoginResult(success=False, error="OTP unavailable")
        else:
            secret = plaintext_secret
        if not secret:
            return AdminLoginResult(success=False, error="OTP not configured")

        # Verify the secret before the reuse decision so that only an
        # authenticated replay (a still-valid code already consumed) can
        # revoke the admin session family. A guessed secret never revokes.
        totp_ok = _is_canonical_totp_code(code) and bool(
            pyotp.TOTP(secret).verify(code, valid_window=1)
        )
        if _same_otp_code(last_code, code):
            if totp_ok:
                _revoke_sessions_on_admin_otp_replay(db, admin_id)
            return AdminLoginResult(
                success=False, error="Code already used — wait for next code"
            )

        if totp_ok:
            # Single-use claim: the pre-check above is racy (two concurrent
            # logins both read the same "last used" value), so the UPDATE must
            # itself refuse a code another request already consumed. Mirror
            # verify_otp_setup/disable_otp and only issue a session when the
            # claim actually lands. Re-assert BOTH secret columns of the
            # verified snapshot (mirroring verify_otp_setup): on a legacy
            # row whose secret sits in the plaintext column (encrypted
            # empty), a sibling rotating only ``totp_secret`` between the
            # read and this write left the encrypted predicate (``'' = ''``)
            # satisfied, so the stale caller minted a session over the new
            # second factor. The encrypted predicate stays last so existing
            # fake-DB doubles keyed on the final parameter keep working.
            now_ms = int(time.time() * 1000)
            cursor = db.execute(
                "UPDATE admin_users SET otp_last_used_code = ?, otp_last_used_at = ?, last_login = ? "
                "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                "AND (otp_last_used_code IS NULL OR otp_last_used_code <> ?) "
                "AND (otp_last_used_at IS NULL OR otp_last_used_at <= ?) "
                "AND totp_enabled = 1 AND COALESCE(totp_secret_encrypted, '') = ?",
                (
                    code,
                    now_ms,
                    now_ms,
                    admin_id,
                    plaintext_secret or "",
                    code,
                    _admin_totp_window_floor_ms(now_ms),
                    encrypted_secret or "",
                ),
            )
            if getattr(cursor, "rowcount", 0) != 1:
                # Concurrent authenticated replay with the same verified code.
                _revoke_sessions_on_admin_otp_replay(db, admin_id)
                return AdminLoginResult(
                    success=False, error="Code already used — wait for next code"
                )
            _consume_otp_challenge(challenge_token)

            requires_password_change = self.check_password_change_required(admin_id)

            return AdminLoginResult(
                success=True,
                token=self.create_session(admin_id),
                user_id=admin_id,
                requires_password_change=requires_password_change,
            )

        import hashlib
        from src.utils.encryption import verify_password as _verify_pwd

        normalized = code.upper().replace("-", "")
        candidate_sha256 = hashlib.sha256(normalized.lower().encode()).hexdigest()
        if backup_codes_hashed:
            try:
                hashed_list = json.loads(backup_codes_hashed)
            except (json.JSONDecodeError, TypeError):
                hashed_list = []
            for i, hashed in enumerate(hashed_list):
                hashed_str = str(hashed)
                # Backup-code digests are secret-derived values: compare them
                # in constant time, matching the hardened core TOTP path
                # (``src.core.auth.totp.verify_backup_code``). A plain ``==``
                # leaks the stored digest through comparison timing.
                if constant_time_compare(candidate_sha256, hashed_str) or _verify_pwd(
                    normalized.lower(), hashed_str
                ):
                    # Burn every copy of the matched digest: a duplicated
                    # stored digest would otherwise survive one consumption
                    # and let the same single-use code be redeemed again.
                    # Bind the burn to BOTH secret columns of the verified
                    # snapshot (mirroring the TOTP claim above and the
                    # disable_otp backup burn): on a legacy plaintext-secret
                    # row, a sibling rotating only ``totp_secret`` between
                    # the snapshot read and this write left the backup
                    # predicate satisfied, so this stale caller burned a
                    # backup code of the rotated credential and minted a
                    # session over the new second factor. The backup-blob
                    # predicate stays last so existing fake-DB doubles
                    # keyed on the final parameter keep working.
                    matched_hash = hashed_list[i]
                    hashed_list = [
                        entry for entry in hashed_list if entry != matched_hash
                    ]
                    cursor = db.execute(
                        "UPDATE admin_users SET backup_codes_hash = ?, last_login = ? "
                        "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                        "AND COALESCE(totp_secret_encrypted, '') = ? "
                        "AND backup_codes_hash = ?",
                        (
                            json.dumps(hashed_list),
                            int(time.time() * 1000),
                            admin_id,
                            plaintext_secret or "",
                            encrypted_secret or "",
                            backup_codes_hashed,
                        ),
                    )
                    if getattr(cursor, "rowcount", 0) != 1:
                        # Authenticated backup-code replay: the code was
                        # verified above, but a concurrent request already
                        # consumed it (or the driver could not report the
                        # claim). Backup codes are single-use second factors,
                        # so a second valid presentation means the credential
                        # leaked. Mirror the TOTP branch above and SEC-225 on
                        # the user-facing path: the admin session family
                        # minted by the winning redemption must die with it.
                        _revoke_sessions_on_admin_otp_replay(db, admin_id)
                        return AdminLoginResult(
                            success=False, error="Backup code already used"
                        )
                    _consume_otp_challenge(challenge_token)

                    requires_password_change = self.check_password_change_required(
                        admin_id
                    )

                    return AdminLoginResult(
                        success=True,
                        token=self.create_session(admin_id),
                        user_id=admin_id,
                        requires_password_change=requires_password_change,
                    )
        elif backup_codes_plaintext:
            codes = backup_codes_plaintext.split(",")
            # Legacy plaintext backup codes are still secrets: scan the whole
            # list with a constant-time comparator instead of the short-circuit
            # ``in``/``==`` so neither the value nor its position leaks through
            # comparison timing.
            matched = -1
            for i, stored in enumerate(codes):
                hit = constant_time_compare(normalized, stored)
                if hit and matched == -1:
                    matched = i
            if matched != -1:
                # Burn every copy of the matched plaintext code (see the
                # hashed branch above): duplicates must not stay redeemable.
                # Same both-secret-columns CAS as the hashed branch: the
                # plaintext backup blob stays the final parameter for the
                # existing fake-DB doubles.
                matched_code = codes[matched]
                codes = [entry for entry in codes if entry != matched_code]
                hashed_remaining = [
                    hashlib.sha256(c.lower().encode()).hexdigest()
                    for c in codes
                    if c.strip()
                ]
                cursor = db.execute(
                    "UPDATE admin_users SET backup_codes = NULL, backup_codes_hash = ?, last_login = ? "
                    "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                    "AND COALESCE(totp_secret_encrypted, '') = ? "
                    "AND backup_codes = ?",
                    (
                        json.dumps(hashed_remaining),
                        int(time.time() * 1000),
                        admin_id,
                        plaintext_secret or "",
                        encrypted_secret or "",
                        backup_codes_plaintext,
                    ),
                )
                if getattr(cursor, "rowcount", 0) != 1:
                    # Same authenticated-replay response as the hashed branch
                    # above: a legacy plaintext backup code that verified but
                    # lost its single-use CAS has leaked, so the derived admin
                    # session family cannot stay live.
                    _revoke_sessions_on_admin_otp_replay(db, admin_id)
                    return AdminLoginResult(
                        success=False, error="Backup code already used"
                    )
                _consume_otp_challenge(challenge_token)

                requires_password_change = self.check_password_change_required(admin_id)

                return AdminLoginResult(
                    success=True,
                    token=self.create_session(admin_id),
                    user_id=admin_id,
                    requires_password_change=requires_password_change,
                )
        return AdminLoginResult(success=False, error="Invalid OTP code")
