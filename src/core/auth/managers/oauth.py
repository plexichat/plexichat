from typing import Optional

import secrets

import utils.logger as logger

from ..exceptions import (
    PermissionDeniedError,
    AuthError,
    EmailNotVerifiedError,
)
from ..models import (
    TokenInfo,
    AuthResult,
    AuditEventType,
    AuthStatus,
)
from ..permissions import has_permission
from ..passwords import generate_policy_compliant_password


from .protocol import AuthManagerProtocol


# SECURITY: silent email auto-link is a documented account-takeover primitive.
# Only these providers are trusted to have performed real ownership verification
# of the asserted address before the login route hands it to ``oauth_login``
# (see api/routes/auth/oauth.py). Keep in sync with OAUTH_PROVIDERS; a new
# provider must be vetted before silent linking is enabled for it. A caller
# that cannot assert BOTH a verified email AND a trusted provider must never be
# able to attach its identity to an existing local account by echoing that
# account's address.
TRUSTED_OAUTH_EMAIL_PROVIDERS = frozenset({"google", "github", "gitlab", "microsoft"})

# Mirrors MAX_ID_TOKEN_CLAIM_LENGTH in api/routes/auth/oauth.py: the route
# already bounds provider ids to 512 chars, and the lookup boundary enforces
# the same bound so no caller can smuggle an unbounded identity past it.
_MAX_OAUTH_IDENTITY_LENGTH = 512
_MALFORMED_IDENTITY_LITERALS = frozenset({"none", "true", "false", "null"})


def _is_well_formed_oauth_identity(value: object) -> bool:
    """True only for a bounded opaque-string identity (provider/external id).

    SECURITY: ``oauth_login`` is the shared identity lookup, reachable by
    callers other than the HTTP callback (which normalizes Google/Microsoft
    opaque-string ids and GitHub/GitLab positive-int ids before calling).
    Accepting a non-string here collapses distinct malformed assertions onto
    one stored identity -- SQLite TEXT affinity binds boolean ``True`` and
    integer ``1`` alike as ``"1"`` -- while list/dict ids crash the binding
    outright. Accept only a non-empty ``str`` of bounded length carrying no
    whitespace/control characters and no stringified missing-value literal.
    """
    if not isinstance(value, str):
        return False
    if not value or len(value) > _MAX_OAUTH_IDENTITY_LENGTH:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    return value.lower() not in _MALFORMED_IDENTITY_LITERALS


class OAuthMixin(AuthManagerProtocol):
    def has_capability(self, token_info: TokenInfo, capability: str) -> bool:
        return has_permission(token_info.permissions, capability)

    def require_capability(self, token_info: TokenInfo, capability: str) -> None:
        if not self.has_capability(token_info, capability):
            raise PermissionDeniedError(f"Missing required permission: {capability}")

    def _encrypt_external_id(self, external_id: str) -> Optional[str]:
        try:
            return self.crypto.encrypt_data(
                external_id, context="external_account:oauth"
            )
        except Exception as e:
            logger.warning(f"Failed to encrypt external_id: {e}")
            return None

    def _audit_failed_oauth_login(
        self, user_id: Optional[int], ip_address: Optional[str], reason: str
    ) -> None:
        """Record a refused OAuth login in the encrypted audit sink.

        The public callback collapses every refusal into a uniform 401/400 and
        only logs it, so repeated attempts against a locked or
        deletion-scheduled account (and age-gate / link failures) left no
        operator-trail row even though the success path and the register-error
        branch are recorded. Emit a failed LOGIN_FAILED row with a fixed reason
        only: no submitted provider assertion, email, external id or raw IP in
        the encrypted details. The public response is unchanged, so this
        operator-only row cannot become an account-existence oracle. The source
        IP still goes through the normal encrypted blind-indexed path used by
        every other LOGIN_FAILED row.
        """
        self._log_audit(
            AuditEventType.LOGIN_FAILED,
            user_id,
            False,
            ip_address,
            details={"reason": reason},
        )

    def oauth_login(
        self,
        provider: str,
        external_id: str,
        email: Optional[str] = None,
        username_hint: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        age: Optional[int] = None,
        dob: Optional[str] = None,
        email_verified: bool = False,
    ) -> AuthResult:
        # SECURITY: fail closed before the (provider, external_id) lookup on
        # any malformed identity shape -- see _is_well_formed_oauth_identity.
        # No lookup, link, registration, or session may proceed from a
        # non-string/blank/literal/over-long provider or external id; the
        # HTTP callback collapses this FAILED verdict to its uniform 401.
        if not _is_well_formed_oauth_identity(provider) or not (
            _is_well_formed_oauth_identity(external_id)
        ):
            return AuthResult(
                status=AuthStatus.FAILED, message="Invalid OAuth identity"
            )

        row = self._db.fetch_one(
            "SELECT user_id FROM auth_external_accounts WHERE provider = ? AND external_id = ?",
            (provider, external_id),
        )

        user_id = None
        if row:
            user_id = row["user_id"]
        else:
            # SECURITY: an unverified address or an untrusted/unknown provider
            # must never silently link to an existing account. Without this
            # gate, any caller able to echo the victim's email could attach its
            # own identity and mint a session for the victim -- without ever
            # controlling that inbox. Fail closed; the HTTP callback sets
            # email_verified only after its provider-specific verification.
            if email and email_verified and provider in TRUSTED_OAUTH_EMAIL_PROVIDERS:
                email_index = self.crypto.blind_index(email, "user_email")
                user_row = self._db.fetch_one(
                    "SELECT id FROM auth_users WHERE email_index = ?", (email_index,)
                )
                if user_row:
                    user_id = user_row["id"]
                    external_id_encrypted = self._encrypt_external_id(external_id)
                    self._db.insert_or_ignore(
                        "auth_external_accounts",
                        [
                            "id",
                            "user_id",
                            "provider",
                            "external_id",
                            "external_id_encrypted",
                            "email_index",
                            "created_at",
                        ],
                        (
                            self._generate_id(),
                            user_id,
                            provider,
                            external_id,
                            external_id_encrypted,
                            email_index,
                            self._get_timestamp(),
                        ),
                    )

        if not user_id:
            accounts_config = self._config.get("accounts", {})
            if accounts_config.get("age_gate_enabled", False):
                if age is None and dob is None:
                    self._audit_failed_oauth_login(
                        None, ip_address, "oauth_age_verification_required"
                    )
                    return AuthResult(
                        status=AuthStatus.FAILED, message="Age verification required"
                    )

            base_username = username_hint or (
                email.split("@")[0] if email else f"{provider}_{external_id[:8]}"
            )

            username = base_username
            attempts = 0
            while attempts < 10 and self._db.fetch_one(
                "SELECT id FROM auth_users WHERE username = ?", (username,)
            ):
                username = f"{base_username}{secrets.token_hex(2)}"
                attempts += 1

            # A raw token_urlsafe(32) draw has ~256 bits of entropy but only a
            # ~74% chance of containing any character the policy counts as
            # "special", so it intermittently failed ``register``'s password
            # validation and broke OAuth auto-link/registration. Use the
            # generator that guarantees every required class while keeping the
            # full CSPRNG strength of the token.
            random_password = generate_policy_compliant_password()

            try:
                user = self.register(
                    username=username,
                    email=email or f"{external_id}@{provider}.internal",
                    password=random_password,
                    ip_address=ip_address,
                    age=age,
                    dob=dob,
                )
                user_id = user.id

                email_index = self.crypto.blind_index(
                    email or f"{external_id}@{provider}.internal", "user_email"
                )
                external_id_encrypted = self._encrypt_external_id(external_id)
                self._db.insert_or_ignore(
                    "auth_external_accounts",
                    [
                        "id",
                        "user_id",
                        "provider",
                        "external_id",
                        "external_id_encrypted",
                        "email_index",
                        "created_at",
                    ],
                    (
                        self._generate_id(),
                        user_id,
                        provider,
                        external_id,
                        external_id_encrypted,
                        email_index,
                        self._get_timestamp(),
                    ),
                )
            except AuthError as e:
                self._log_audit(
                    AuditEventType.LOGIN_FAILED,
                    None,
                    False,
                    ip_address,
                    details={"error": str(e), "provider": provider},
                )
                return AuthResult(status=AuthStatus.FAILED, message=str(e))

        user_obj = self.get_user(user_id)
        if not user_obj:
            self._audit_failed_oauth_login(
                user_id, ip_address, "oauth_user_creation_failed"
            )
            return AuthResult(status=AuthStatus.FAILED, message="User creation failed")

        row = self._db.fetch_one(
            "SELECT totp_enabled, deletion_status, email_verified FROM auth_users WHERE id = ?",
            (user_id,),
        )
        if row and row.get("deletion_status") == "frozen":
            self._audit_failed_oauth_login(
                user_id, ip_address, "oauth_account_scheduled_for_deletion"
            )
            return AuthResult(
                status=AuthStatus.FAILED,
                message="Account is scheduled for deletion",
            )

        if user_obj.account_locked:
            self._audit_failed_oauth_login(user_id, ip_address, "oauth_account_locked")
            return AuthResult(status=AuthStatus.FAILED, message="Account locked")

        # Mirror password login / passkey auth / complete_2fa: an OAuth login
        # must not mint a session for an account whose email is still
        # unverified when verification is required. Every other authentication
        # path enforces this gate; leaving it out here let an OAuth assertion
        # bypass the email-verification control entirely.
        accounts_config = self._config.get("accounts", {})
        if accounts_config.get("require_email_verification", False) and not bool(
            row.get("email_verified", 0)
        ):
            self._audit_failed_oauth_login(
                user_id, ip_address, "oauth_email_not_verified"
            )
            raise EmailNotVerifiedError("Email not verified")

        # OAuth login must respect 2FA exactly like password login; otherwise a
        # compromised linked account bypasses the second factor entirely.
        if row and row.get("totp_enabled"):
            challenge = self._create_2fa_challenge(
                user_id, None, ip_address, user_agent
            )
            return AuthResult(
                status=AuthStatus.TWO_FACTOR_REQUIRED,
                challenge_token=challenge.token,
                methods=["totp", "backup_code"],
                expires_in=300,
            )

        session = self._create_session(user_id, None, ip_address, user_agent)

        now = self._get_timestamp()
        self._db.execute(
            "UPDATE auth_users SET last_login_at = ?, failed_login_attempts = 0 WHERE id = ?",
            (now, user_id),
        )
        self._db.execute(
            "UPDATE auth_external_accounts SET last_login_at = ? WHERE user_id = ? AND provider = ?",
            (now, user_id, provider),
        )

        self._log_audit(
            AuditEventType.LOGIN_SUCCESS,
            user_id,
            True,
            ip_address,
            details={"provider": provider},
        )

        return AuthResult(
            status=AuthStatus.SUCCESS,
            token=session.token,
            user=user_obj,
            session=session,
        )
