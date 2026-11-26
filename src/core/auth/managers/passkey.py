from typing import Optional, List, Dict, Any

from ..models import AuditEventType
from ..exceptions import UserNotFoundError, InvalidCredentialsError, AccountLockedError
from ..models import AuthStatus, User, AccountType, AuthResult
from ..permissions import permissions_from_json
from src.core.database import invalidate_pattern
from ..gateway_revocation import close_user_gateway_connections

import utils.logger as logger

from .protocol import AuthManagerProtocol


class PasskeyMixin(AuthManagerProtocol):
    def generate_passkey_registration_options(
        self,
        user_id: int,
        device_name: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self.passkeys.is_available():
            raise RuntimeError("Passkey support not available")

        user = self.get_user(user_id)
        if not user:
            raise UserNotFoundError("User not found")

        options = self.passkeys.generate_registration_options(
            user_id=user_id,
            username=user.username,
            device_name=device_name,
        )

        if not options:
            return None

        return {
            "challenge_id": options.challenge_id,
            "options": options.options_dict,
        }

    def verify_passkey_registration(
        self,
        user_id: int,
        challenge_id: str,
        credential_response: Dict[str, Any],
        ip_address: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self.passkeys.is_available():
            raise RuntimeError("Passkey support not available")

        credential = self.passkeys.verify_registration(
            user_id=user_id,
            challenge_id=challenge_id,
            credential_response=credential_response,
        )

        if not credential:
            # A rejected WebAuthn registration ceremony is a security-
            # relevant refusal (forged/replayed/malformed attestation).
            # Every other passkey outcome writes an audit row, and the
            # public route collapses this refusal into a uniform 400 with
            # only a log line, leaving no operator-trail record. Emit a
            # failed PASSKEY_REGISTERED row with a fixed reason only: no
            # submitted challenge/credential, no email and no raw IP.
            self._log_audit(
                AuditEventType.PASSKEY_REGISTERED,
                user_id,
                False,
                details={"reason": "passkey_registration_failed"},
            )
            return None

        self._log_audit(
            AuditEventType.PASSKEY_REGISTERED,
            user_id,
            True,
            ip_address,
            details={"credential_id": credential.credential_id[:20] + "..."},
        )

        return {
            "id": credential.id,
            "credential_id": credential.credential_id,
            "device_name": credential.device_name,
            "device_type": credential.device_type,
            "backed_up": credential.backed_up,
        }

    def generate_passkey_authentication_options(
        self,
        username: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.passkeys.is_available():
            raise RuntimeError("Passkey support not available")

        options = self.passkeys.generate_authentication_options(username=username)

        return {
            "challenge_id": options.challenge_id,
            "options": options.options_dict,
        }

    def verify_passkey_authentication(
        self,
        challenge_id: str,
        credential_response: Dict[str, Any],
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> AuthResult:
        if not self.passkeys.is_available():
            raise RuntimeError("Passkey support not available")

        result = self.passkeys.verify_authentication(
            challenge_id=challenge_id,
            credential_response=credential_response,
        )

        if not result:
            # A rejected WebAuthn assertion on the public passkey-login
            # route is a security-relevant refusal (a stolen/lost key or
            # credential-stuffing attempt). Every other passkey outcome
            # writes an audit row, and the route collapses this refusal
            # into one uniform 401 with only a log line, so the operator
            # trail had no record of the failure. Emit a failed
            # PASSKEY_AUTHENTICATED row with a fixed reason only: no
            # submitted assertion, no credential id and no raw IP in
            # details. A failed assertion has no authenticated user, so
            # the row is unattributed, matching an unknown-user login
            # failure.
            self._log_audit(
                AuditEventType.PASSKEY_AUTHENTICATED,
                None,
                False,
                details={"reason": "passkey_verification_failed"},
            )
            raise InvalidCredentialsError("Passkey authentication failed")

        user_id = result["user_id"]

        user_row = self._db.fetch_one(
            """SELECT * FROM auth_users WHERE id = ?""",
            (user_id,),
        )
        if not user_row:
            raise UserNotFoundError("User not found")

        if user_row.get("deletion_status") == "frozen":
            raise AccountLockedError(
                "Account is scheduled for deletion. Contact an administrator to cancel."
            )

        if user_row["account_locked"]:
            raise AccountLockedError("Account locked")

        accounts_config = self._config.get("accounts", {})
        if accounts_config.get("require_email_verification", False) and not bool(
            user_row.get("email_verified", 0)
        ):
            from ..exceptions import EmailNotVerifiedError

            raise EmailNotVerifiedError("Email not verified")

        # A passkey is a first factor only; users with TOTP enabled must still
        # complete the second-factor challenge, mirroring password login.
        if user_row.get("totp_enabled"):
            challenge = self._create_2fa_challenge(
                user_id, None, ip_address, user_agent
            )
            return AuthResult(
                status=AuthStatus.TWO_FACTOR_REQUIRED,
                challenge_token=challenge.token,
                methods=["totp", "backup_code"],
                expires_in=300,
            )

        device_id = (
            self._track_device(user_id, {"type": "passkey"}) if user_id else None
        )
        if ip_address:
            self._track_ip(user_id, ip_address)

        session = self._create_session(user_id, device_id, ip_address, user_agent)

        self._db.execute(
            "UPDATE auth_users SET last_login_at = ? WHERE id = ?",
            (self._get_timestamp(), user_id),
        )

        self._log_audit(
            AuditEventType.PASSKEY_AUTHENTICATED,
            user_id,
            True,
            ip_address,
            device_id,
            details={"credential_id": result["credential_id"][:20] + "..."},
        )

        email = None
        if user_row["email_encrypted"]:
            try:
                email = self.crypto.decrypt_data(
                    user_row["email_encrypted"], context=str(user_id)
                )
            except Exception:
                email = "[decryption failed]"

        user = User(
            id=user_id,
            account_type=AccountType(user_row["account_type"]),
            username=user_row["username"],
            email=email,
            permissions=permissions_from_json(user_row["permissions"]),
            created_at=user_row["created_at"],
            updated_at=user_row["updated_at"],
            email_verified=bool(user_row.get("email_verified", 0)),
            account_locked=bool(user_row.get("account_locked", 0)),
            force_username_change=bool(user_row.get("force_username_change", 0)),
            failed_login_attempts=user_row.get("failed_login_attempts", 0),
            locked_until=user_row.get("locked_until"),
            last_login_at=self._get_timestamp(),
            totp_enabled=bool(user_row.get("totp_enabled", 0)),
            age_verified=bool(user_row.get("age_verified", 0)),
        )

        return AuthResult(
            status=AuthStatus.SUCCESS,
            token=session.token,
            user=user,
            session=session,
        )

    def list_passkeys(self, user_id: int) -> List[Dict[str, Any]]:
        if not self.passkeys.is_available():
            return []

        passkeys = self.passkeys.list_passkeys(user_id)
        return [
            {
                "id": p.id,
                "credential_id": p.credential_id,
                "device_name": p.device_name,
                "device_type": p.device_type,
                "created_at": p.created_at,
                "last_used_at": p.last_used_at,
                "backed_up": p.backed_up,
                "revoked": p.revoked,
            }
            for p in passkeys
        ]

    def revoke_passkey(
        self, user_id: int, passkey_id: int, ip_address: Optional[str] = None
    ) -> bool:
        if not self.passkeys.is_available():
            return False

        # The passkey-state write and the session revocation are ONE credential
        # transition. SQLite runs with isolation_level=None (each execute()
        # commits immediately), so the old code wrote the credential's revoked
        # flag (and, for the last remaining key, passkey_enabled = 0) through
        # the PasskeyManager and then revoked every session in a separate
        # autocommit write. A failure or crash between them left a
        # half-transition: a lost/stolen key marked revoked while its bearer
        # sessions stayed live, defeating the remediation. Hold all of the
        # writes in one transaction so a failure in any rolls the whole removal
        # back. Fall back to legacy autocommit only for DB doubles / drivers
        # that do not expose transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        revoked_ids: List[int] = []
        if supports_txn:
            self._db.begin_transaction()
        try:
            result = self.passkeys.revoke_passkey(user_id, passkey_id)

            if result:
                # A passkey is a first-factor credential: disabling it only blocks
                # NEW logins. Sessions carry no credential-version binding, so a
                # token minted from this key (a lost/stolen security key, or a
                # passkey synced into a compromised account) would otherwise stay
                # valid until natural expiry and defeat the user's remediation.
                # Retire every session as part of the credential removal, exactly
                # as password change/reset, email change and 2FA changes do.
                # Capture the exact sessions being retired so the
                # cross-worker revocation can close only those sockets.
                revoked_rows = self._db.fetch_all(
                    "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0",
                    (user_id,),
                )
                revoked_ids = [int(row["id"]) for row in revoked_rows]
                self._db.execute(
                    "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
                )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "Passkey revoke rollback failed for user %s: %s",
                        user_id,
                        rb_exc,
                    )
            raise

        if result:
            # A just-revoked session must not keep answering from a warm
            # ``token_verify:*`` verdict for the length of the verify TTL.
            invalidate_pattern("token_verify:*")
            self._log_audit(
                AuditEventType.PASSKEY_REVOKED,
                user_id,
                True,
                ip_address,
                details={"passkey_id": passkey_id},
            )
            # DB sessions and the verify verdict are gone, but an
            # already-authenticated gateway socket survives until the
            # server closes it. Close local sockets and publish the
            # cross-worker revocation so every worker drops its own copy.
            try:
                from src.core.events.gateway_emit import emit_security_alert

                emit_security_alert(
                    user_id,
                    "session_revoked",
                    detail={"revoke": True, "session_ids": revoked_ids},
                )
            except Exception as exc:  # pragma: no cover - best effort
                logger.debug(
                    f"passkey-revoke session_revoked alert not emitted: {exc}"
                )
            close_user_gateway_connections(user_id, "Passkey revoked")

        return result

    def rename_passkey(self, user_id: int, passkey_id: int, new_name: str) -> bool:
        if not self.passkeys.is_available():
            return False

        result = self.passkeys.rename_passkey(user_id, passkey_id, new_name)

        if result:
            self._log_audit(
                AuditEventType.PASSKEY_RENAMED,
                user_id,
                True,
                details={"passkey_id": passkey_id, "new_name": new_name},
            )

        return result
