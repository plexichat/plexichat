"""
OTP setup management mixin providing begin_otp_setup, disable_otp, and regenerate_backup_codes.
"""

import hashlib
import json
import secrets
import time
from typing import Any, List, Tuple

import pyotp

from .dataclasses import AdminLoginResult
from .helpers import (
    _check_admin_password_budget,
    _create_otp_challenge,
    _verify_admin_password,
)
from .otp_mixin import (
    _admin_totp_window_floor_ms,
    _check_admin_otp_budget,
    _conditional_update_consumed,
    _is_canonical_totp_code,
)
from src.core.database.cache.request_local import coalesced_cache_get
from src.core.security.secrets import constant_time_compare

# The OTP-disable request derives the stored ``admin_users.backup_codes_hash``
# blob twice: the live gate matches the presented code against its digests,
# then the projection builds the remaining digests for the single-use
# compare-and-set update. Both need the identical list, so the parse is
# memoized in the per-request cache. The key is a digest of the blob, never
# the stored secret material; malformed blobs still raise at the call sites,
# so verification and fail-closed behaviour are unchanged.
_BACKUP_CODES_HASH_DECODE_PREFIX = "admin:otp-backup-codes-hash:"


def _backup_codes_hashed_for_request(backup_codes_hashed: Any) -> Any:
    """Deserialize one stored admin backup-code hash blob per request."""
    if not isinstance(backup_codes_hashed, str):
        return json.loads(backup_codes_hashed)
    digest = hashlib.sha256(backup_codes_hashed.encode("utf-8")).hexdigest()
    return coalesced_cache_get(
        _BACKUP_CODES_HASH_DECODE_PREFIX + digest,
        loader=lambda: json.loads(backup_codes_hashed),
    )


class OTPSetupMixin:
    _db: Any

    """OTP lifecycle management (setup, disable, backup codes)."""

    def begin_otp_setup(self, admin_id: int, current_password: str) -> AdminLoginResult:
        """Start a new admin OTP setup flow after password verification."""
        # This flow re-verifies the current password from an already
        # authenticated admin session, so it bypasses the per-IP admin-login
        # limiter. Charge the same account-scoped, fail-closed
        # ``admin_login_account:`` budget as login / step-up reauth /
        # password change / backup-code regeneration BEFORE any Argon2 work.
        # Without it a caller holding a stolen session gets unlimited online
        # password guesses here. Deny uniformly with a wrong password so the
        # budget stays unobservable.
        # Admin sessions bypass the shared per-route limiter by default, so the
        # password re-check on this endpoint was the only unbounded online
        # password guess left: a caller holding a stolen session could churn
        # TOTP secrets and brute-force the credential forever. Charge the same
        # account-scoped budget the login path uses (fail-closed namespace), so
        # switching endpoints cannot double the guess allowance. Return the
        # same error as a wrong password and burn the same Argon2 work, so the
        # throttle state is not observable to the caller.
        if not _check_admin_password_budget(admin_id):
            from .auth_mixin import _burn_dummy_admin_password_verify

            _burn_dummy_admin_password_verify(current_password)
            return AdminLoginResult(
                success=False,
                error="Incorrect current password",
                rate_limited=True,
            )

        valid, row, message = _verify_admin_password(
            self._db, admin_id, current_password
        )
        if not valid or row is None:
            return AdminLoginResult(success=False, error=message)

        from src.utils.encryption import encrypt_data as _encrypt

        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        username = row["username"] if isinstance(row, dict) else row[0]
        qr_uri = totp.provisioning_uri(name=username, issuer_name="Plexichat Admin")
        encrypted_secret = _encrypt(secret, context=f"admin_totp:{admin_id}")
        # SECURITY: installing a new pending OTP secret is a credential
        # generation authorized against the password-verified snapshot read
        # above, so bind the write to that exact snapshot. Without the CAS a
        # sibling worker that rotates the password (the compromise response
        # to a stolen session), confirms setup, disables OTP, or installs a
        # different pending secret between the verify and this write is
        # silently overwritten: the account ends up disabled/must-setup on
        # THIS caller's just-minted secret, handing the new second factor to
        # whoever held only the stale snapshot. Mirror disable_otp /
        # regenerate_backup_codes: re-assert password, both secret columns
        # and the enabled/must-setup state, and fail closed (disclosing no
        # secret, minting no challenge) on zero or unreportable rowcount.
        if isinstance(row, dict):
            snapshot_password_hash = row.get("password_hash") or ""
            snapshot_totp_enabled = 1 if row.get("totp_enabled") else 0
            snapshot_must_setup_otp = 1 if row.get("must_setup_otp") else 0
            snapshot_secret = row.get("totp_secret") or ""
            snapshot_encrypted_secret = row.get("totp_secret_encrypted") or ""
        else:
            snapshot_password_hash = (row[2] or "") if len(row) > 2 else ""
            snapshot_totp_enabled = 1 if len(row) > 5 and row[5] else 0
            snapshot_must_setup_otp = 1 if len(row) > 6 and row[6] else 0
            snapshot_secret = (row[8] or "") if len(row) > 8 else ""
            snapshot_encrypted_secret = (row[9] or "") if len(row) > 9 else ""
        cursor = self._db.execute(
            """
            UPDATE admin_users
            SET totp_secret = NULL, totp_secret_encrypted = ?, totp_enabled = 0, must_setup_otp = 1,
                backup_codes = NULL, backup_codes_hash = NULL,
                otp_last_used_code = NULL, otp_last_used_at = NULL
            WHERE id = ? AND COALESCE(password_hash, '') = ?
              AND COALESCE(totp_secret_encrypted, '') = ?
              AND COALESCE(totp_secret, '') = ?
              AND COALESCE(totp_enabled, 0) = ? AND COALESCE(must_setup_otp, 0) = ?
            """,
            (
                encrypted_secret,
                admin_id,
                snapshot_password_hash,
                snapshot_encrypted_secret,
                snapshot_secret,
                snapshot_totp_enabled,
                snapshot_must_setup_otp,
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

    def disable_otp(
        self, admin_id: int, current_password: str, code: str
    ) -> Tuple[bool, str]:
        """Disable OTP for the current admin after password and OTP verification."""
        # Password re-verification here bypasses the per-IP admin-login
        # limiter too; the OTP budgets below do not bound password guesses.
        # Charge the shared account-scoped password budget before any Argon2
        # work and deny uniformly with a wrong password.
        # This endpoint re-verifies the current password from an already
        # authenticated admin session, which bypasses the shared per-route
        # limiter. Charge the same account-scoped, fail-closed password budget
        # as login/begin_otp_setup before spending Argon2 on the guess, or a
        # stolen session could brute-force the credential here. Deny with the
        # same message and ballast work as a wrong password so the budget
        # state stays unobservable to the caller.
        if not _check_admin_password_budget(admin_id):
            from .auth_mixin import _burn_dummy_admin_password_verify

            _burn_dummy_admin_password_verify(current_password)
            return False, "Incorrect current password"

        valid, row, message = _verify_admin_password(
            self._db, admin_id, current_password
        )
        if not valid or row is None:
            return False, message

        from .helpers import _check_otp_attempt_limit

        if not _check_otp_attempt_limit(f"disable:{admin_id}"):
            return False, "Too many OTP attempts"
        # Keep the disable flow on the same account-wide budget as login/setup.
        # Without this, an attacker with the password could alternate between
        # verify-otp and disable-otp and double their guessing allowance.
        if not _check_admin_otp_budget(admin_id):
            return False, "Too many OTP attempts"

        # The password-verification read above already selected every OTP
        # column we need (totp_secret, totp_secret_encrypted, totp_enabled,
        # backup_codes, backup_codes_hash). Reuse that row instead of paying
        # for a second admin_users round trip.
        secret_row = row
        if isinstance(secret_row, dict):
            encrypted_secret = secret_row.get("totp_secret_encrypted")
            plaintext_secret = secret_row.get("totp_secret")
            totp_enabled = bool(secret_row["totp_enabled"])
            backup_codes_plaintext = secret_row.get("backup_codes") or ""
            backup_codes_hashed = secret_row.get("backup_codes_hash")
        else:
            # Defensive: _verify_admin_password normalizes to a dict, but keep
            # tuple access aligned with its SELECT column order if that ever
            # changes back.
            totp_enabled = bool(secret_row[5]) if len(secret_row) > 5 else False
            backup_codes_plaintext = secret_row[7] if len(secret_row) > 7 else ""
            plaintext_secret = secret_row[8] if len(secret_row) > 8 else None
            encrypted_secret = secret_row[9] if len(secret_row) > 9 else None
            backup_codes_hashed = secret_row[10] if len(secret_row) > 10 else None

        secret = None
        if encrypted_secret:
            try:
                from src.utils.encryption import decrypt_data as _decrypt

                secret = _decrypt(encrypted_secret, context=f"admin_totp:{admin_id}")
            except Exception:
                # A decryption failure must not downgrade OTP to a plaintext
                # secret stored for legacy compatibility.
                return False, "OTP unavailable"
        else:
            secret = plaintext_secret

        if not totp_enabled or not secret:
            return False, "OTP is not enabled"

        import hashlib
        from src.utils.encryption import verify_password as _verify_pwd

        normalized = code.upper().replace("-", "")
        candidate_sha256 = hashlib.sha256(normalized.lower().encode()).hexdigest()
        verified = False
        verified_backup_index = None

        # TOTP disable must honor the same single-use replay rule as login.
        # pyotp NFKC-normalises its input, so a fullwidth homoglyph of a code
        # already consumed via login/setup verifies here while the raw-code
        # single-use CAS below no longer matches it. Pin TOTP codes to the
        # canonical ASCII grammar (same gate as verify_otp/verify_otp_setup);
        # backup codes keep their separate XXXX-XXXX hex branch below.
        # SECURITY: the single-use TOTP claim, the backup-code burn, the
        # session eviction and the final state write below are ONE credential
        # transition authorised against the password-verified snapshot read
        # above. They used to autocommit one by one, so a sibling rotating
        # only the password between that read and the final CAS (every
        # secret-bound intermediate write still matched) let this stale
        # caller burn a backup code and delete every admin session of the
        # NEW credential before the final CAS refused the disable. Hold
        # every write in one transaction and roll back on any refusal so a
        # lost race leaves the rotated credential untouched. Fall back to
        # legacy autocommit only for DB doubles/drivers without transaction
        # control (mirrors the user-facing disable_2fa).
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()

        def _rollback_disable() -> None:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception:
                    # Best-effort cleanup only; the transaction mixin
                    # discards a connection whose rollback failed.
                    pass

        def _refuse(message):
            _rollback_disable()
            return False, message

        try:
            if _is_canonical_totp_code(code) and pyotp.TOTP(secret).verify(
                code, valid_window=1
            ):
                now_ms = int(time.time() * 1000)
                # Same whole-window single-use claim as verify_otp: the exact-code
                # CAS alone leaves the adjacent still-valid codes of this window
                # live, and the secret/password verified above can rotate before
                # this write. Re-assert BOTH secret columns of the verified
                # snapshot (mirroring verify_otp/verify_otp_setup): on a legacy
                # row whose secret sits in the plaintext column (encrypted
                # empty), a sibling rotating only ``totp_secret`` left the
                # encrypted predicate (``'' = ''``) satisfied, so the stale
                # caller claimed the window over the new second factor and the
                # final disable below cleared it. Encrypted stays last so
                # existing fake-DB doubles keyed on the final parameter work.
                cursor = self._db.execute(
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
                    return _refuse("Code already used — wait for next code")
                verified = True

            if not verified:
                if backup_codes_hashed:
                    try:
                        hashed_list = _backup_codes_hashed_for_request(
                            backup_codes_hashed
                        )
                        for i, h in enumerate(hashed_list):
                            h_str = str(h)
                            # Backup-code digests are secret-derived values: route
                            # the comparison through the constant-time helper, as
                            # verify_otp() does. A plain ``==`` leaks the stored
                            # digest through comparison timing.
                            if constant_time_compare(
                                candidate_sha256, h_str
                            ) or _verify_pwd(normalized.lower(), h_str):
                                verified_backup_index = i
                                verified = True
                                break
                    except (json.JSONDecodeError, TypeError):
                        pass
                if not verified and backup_codes_plaintext:
                    codes = [
                        item for item in str(backup_codes_plaintext).split(",") if item
                    ]
                    # Legacy plaintext codes are secrets too. Scan the whole list
                    # with a constant-time comparator instead of ``in``/``index``,
                    # which short-circuit and leak the value and index by timing.
                    matched = -1
                    for i, stored in enumerate(codes):
                        if constant_time_compare(normalized, stored) and matched == -1:
                            matched = i
                    if matched != -1:
                        verified_backup_index = matched
                        verified = True
            if not verified:
                return _refuse("Invalid OTP or backup code")

            if verified_backup_index is not None and backup_codes_hashed:
                try:
                    hashed_list = _backup_codes_hashed_for_request(backup_codes_hashed)
                except (json.JSONDecodeError, TypeError):
                    hashed_list = []
                if verified_backup_index >= len(hashed_list):
                    return _refuse("Invalid OTP or backup code")
                # Burn every copy of the matched digest, not just the matched
                # slot, so a duplicated stored digest cannot be redeemed twice.
                # Bind the burn to BOTH secret columns of the verified snapshot
                # (mirroring the TOTP claim and the final disable below): on a
                # legacy plaintext-secret row, a sibling rotating only
                # ``totp_secret`` after the password-verify read left the backup
                # blob predicate satisfied, so this stale caller burned a backup
                # code and then revoked every session of the new credential
                # before the final CAS refused the disable. The backup-blob
                # predicate stays last so existing fake-DB doubles keyed on the
                # final parameter keep working.
                matched_hash = hashed_list[verified_backup_index]
                remaining = [entry for entry in hashed_list if entry != matched_hash]
                cursor = self._db.execute(
                    "UPDATE admin_users SET backup_codes_hash = ? WHERE id = ? "
                    "AND COALESCE(totp_secret, '') = ? "
                    "AND COALESCE(totp_secret_encrypted, '') = ? "
                    "AND backup_codes_hash = ?",
                    (
                        json.dumps(remaining),
                        admin_id,
                        plaintext_secret or "",
                        encrypted_secret or "",
                        backup_codes_hashed,
                    ),
                )
                if getattr(cursor, "rowcount", 0) != 1:
                    return _refuse("Invalid OTP or backup code")
            elif verified_backup_index is not None and backup_codes_plaintext:
                codes = [
                    item for item in str(backup_codes_plaintext).split(",") if item
                ]
                if verified_backup_index >= len(codes):
                    return _refuse("Invalid OTP or backup code")
                # Burn every copy of the matched plaintext code (see above).
                # Same both-secret-columns CAS as the hashed branch: the
                # plaintext backup blob stays the final parameter for the
                # existing fake-DB doubles.
                matched_code = codes[verified_backup_index]
                codes = [entry for entry in codes if entry != matched_code]
                cursor = self._db.execute(
                    "UPDATE admin_users SET backup_codes = ?, backup_codes_hash = NULL "
                    "WHERE id = ? AND COALESCE(totp_secret, '') = ? "
                    "AND COALESCE(totp_secret_encrypted, '') = ? "
                    "AND backup_codes = ?",
                    (
                        (",").join(codes) if codes else None,
                        admin_id,
                        plaintext_secret or "",
                        encrypted_secret or "",
                        backup_codes_plaintext,
                    ),
                )
                if getattr(cursor, "rowcount", 0) != 1:
                    return _refuse("Invalid OTP or backup code")

            # SECURITY: disabling OTP is a credential transition, so every
            # outstanding admin session must die with it. ``validate_session``
            # authenticates a session row by token/expiry/lock state alone and
            # never re-checks OTP state, so leaving ``admin_sessions`` rows in
            # place would let a session minted under the old second factor keep
            # full admin access after the disable -- bypassing the
            # ``must_setup_otp = 1`` forced re-enrollment below and surviving a
            # compromise-driven disable. Mirror the password-change path and
            # delete every session for this admin (the caller re-authenticates
            # and is forced through OTP setup on the next login). Run this
            # BEFORE the state write so a revocation failure aborts the disable
            # fail-closed with OTP still enabled instead of leaving a disabled
            # account whose old sessions still work.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ?",
                (admin_id,),
            )

            password_hash = (
                secret_row.get("password_hash")
                if isinstance(secret_row, dict)
                else (secret_row[2] if len(secret_row) > 2 else None)
            )
            # The disable is a credential transition authorized against a snapshot
            # read earlier in this call. Re-assert the verified secret AND password
            # in the write itself (the user-facing disable_2fa got the same CAS in
            # SEC-128): a sibling worker rotating either credential in between must
            # make this a no-op, not disable the NEW credential with a stale code.
            # Bind BOTH secret columns (mirroring verify_otp_setup's enable):
            # on a legacy plaintext-secret row, rotating only ``totp_secret``
            # after the claim left the encrypted predicate (``'' = ''``)
            # satisfied, so this stale caller cleared the new second factor.
            # The password predicate stays last so existing fake-DB doubles
            # keyed on the final parameter keep working.
            cursor = self._db.execute(
                """
                UPDATE admin_users
                SET totp_enabled = 0, totp_secret = NULL, totp_secret_encrypted = NULL,
                    backup_codes = NULL, backup_codes_hash = NULL, must_setup_otp = 1
                WHERE id = ? AND totp_enabled = 1
                  AND COALESCE(totp_secret, '') = ?
                  AND COALESCE(totp_secret_encrypted, '') = ?
                  AND COALESCE(password_hash, '') = ?
                """,
                (
                    admin_id,
                    plaintext_secret or "",
                    encrypted_secret or "",
                    password_hash or "",
                ),
            )
            if not _conditional_update_consumed(cursor):
                return _refuse("OTP changed concurrently; retry")
            if supports_txn:
                self._db.commit()
            return True, "OTP disabled"
        except Exception:
            _rollback_disable()
            raise

    def regenerate_backup_codes(
        self, admin_id: int, current_password: str
    ) -> Tuple[bool, List[str], str]:
        """Regenerate admin backup codes after password verification."""
        # This flow re-verifies the current password from an already
        # authenticated admin session, bypassing the shared per-route
        # limiter. Charge the account-scoped, fail-closed
        # ``admin_login_account:`` budget (a cross-worker counter) BEFORE
        # any Argon2 work: without it a caller holding a stolen session
        # could multiply the admin's online password guesses here. Deny
        # uniformly with a wrong password so the budget stays unobservable.
        # Same password re-check surface as begin_otp_setup/disable_otp: charge
        # the account-scoped fail-closed budget before any Argon2 work so this
        # endpoint cannot be used to multiply the admin password guesses.
        if not _check_admin_password_budget(admin_id):
            from .auth_mixin import _burn_dummy_admin_password_verify

            _burn_dummy_admin_password_verify(current_password)
            return False, [], "Incorrect current password"

        valid, row, message = _verify_admin_password(
            self._db, admin_id, current_password
        )
        if not valid or row is None:
            return False, [], message

        # _verify_admin_password already selected totp_enabled on the row we
        # just verified the password against; a second read of the same value
        # was pure overhead on this hot path.
        totp_enabled = (
            bool(row["totp_enabled"]) if isinstance(row, dict) else bool(row[5])
        )
        if not totp_enabled:
            return False, [], "Enable OTP before generating backup codes"

        from src.core.auth.totp import hash_backup_codes as _hash_backup_codes

        # Backup codes are single-use: a duplicated code would hash to two
        # identical digests, and consuming one copy would leave the other
        # redeemable. Mint distinct codes only (bounded retries fail closed
        # rather than looping on a broken RNG).
        backup_codes: List[str] = []
        _seen_backup_codes = set()
        _backup_code_attempts = 0
        while len(backup_codes) < 10:
            _backup_code_attempts += 1
            if _backup_code_attempts > 1000:
                return False, [], "OTP unavailable"
            _candidate = secrets.token_hex(4).upper()
            if _candidate in _seen_backup_codes:
                continue
            _seen_backup_codes.add(_candidate)
            backup_codes.append(_candidate)
        hashed_codes = _hash_backup_codes(backup_codes)
        password_hash = (
            row.get("password_hash")
            if isinstance(row, dict)
            else (row[2] if len(row) > 2 else None)
        )
        # Bind the recovery-code rewrite to the credential snapshot verified
        # above (the user-facing regenerate_backup_codes got the same CAS in
        # SEC-173): a concurrent password rotation or OTP disable must make
        # this a no-op instead of minting fresh second factors under the new
        # credential from an old authorization. Re-assert BOTH secret
        # columns too, mirroring begin_otp_setup / the login-path install:
        # a sibling that disables and re-confirms a NEW TOTP secret (enabled
        # is 1 again, password unchanged) between the verify read and this
        # write must not have its recovery codes replaced -- and disclosed
        # to this stale caller -- under the new second factor. The password
        # predicate stays last so existing fake-DB doubles keyed on the
        # final parameter keep working.
        if isinstance(row, dict):
            snapshot_secret = row.get("totp_secret") or ""
            snapshot_encrypted_secret = row.get("totp_secret_encrypted") or ""
        else:
            snapshot_secret = (row[8] or "") if len(row) > 8 else ""
            snapshot_encrypted_secret = (row[9] or "") if len(row) > 9 else ""
        cursor = self._db.execute(
            "UPDATE admin_users SET backup_codes = NULL, backup_codes_hash = ? "
            "WHERE id = ? AND totp_enabled = 1 "
            "AND COALESCE(totp_secret_encrypted, '') = ? "
            "AND COALESCE(totp_secret, '') = ? "
            "AND COALESCE(password_hash, '') = ?",
            (
                json.dumps(hashed_codes),
                admin_id,
                snapshot_encrypted_secret,
                snapshot_secret,
                password_hash or "",
            ),
        )
        if not _conditional_update_consumed(cursor):
            return False, [], "OTP state changed concurrently; retry"
        return True, backup_codes, "Backup codes regenerated"
