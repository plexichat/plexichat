"""
Auth schemas - Request/response models for authentication endpoints.
"""

from typing import Optional, List
from pydantic import BaseModel, Field, EmailStr, ConfigDict
from .policy_types import UIText
from .url_types import HttpUrl

from .common import SnowflakeID


#: Structural ceiling for a password carried in a request body. The configurable
#: policy (12..128 characters by default) is the real acceptance rule and is
#: enforced in ``core.auth.passwords``; this bound only prevents an arbitrarily
#: large value (the API accepts bodies up to 10 MB) from reaching a password
#: hasher or verifier before the policy check runs.
MAX_PASSWORD_INPUT_LENGTH = 1024

#: Structural ceiling for a login identifier. The field accepts either a
#: username (bounded to 32 at registration) or an email address (254 per
#: RFC 5321 and ``MAX_EMAIL_LENGTH``); the larger value is used so a valid
#: email login is not refused. Without a ceiling a multi-megabyte value is
#: materialized by Pydantic and pushed through the username-blacklist and DB
#: lookup paths before rate limiting or credential checks can reject it.
MAX_LOGIN_IDENTIFIER_LENGTH = 254


class RegisterRequest(BaseModel):
    username: UIText = Field(..., min_length=3, max_length=32, description="Username")
    email: EmailStr = Field(..., description="Email address")
    password: str = Field(
        ..., min_length=1, max_length=MAX_PASSWORD_INPUT_LENGTH, description="Password"
    )
    age: Optional[int] = Field(
        None, description="User age (required if age gate enabled in boolean mode)"
    )
    age_verified: Optional[bool] = Field(
        None, description="Simple age verification check (alternative to age field)"
    )
    dob: Optional[str] = Field(
        None,
        description="User date of birth YYYY-MM-DD (required if age gate enabled in dob mode)",
    )


class LoginRequest(BaseModel):
    """User login request."""

    model_config = ConfigDict(from_attributes=True)

    username: UIText = Field(
        ...,
        max_length=MAX_LOGIN_IDENTIFIER_LENGTH,
        description="Username or email",
    )
    password: str = Field(
        ..., min_length=1, max_length=MAX_PASSWORD_INPUT_LENGTH, description="Password"
    )
    device_fingerprint: Optional[str] = Field(
        None,
        min_length=8,
        max_length=256,
        description=(
            "Stable client device fingerprint. Required for trusted-device "
            "(2FA skip) support; devices can be marked trusted via /auth/devices/trust."
        ),
    )


class TwoFactorRequest(BaseModel):
    """Two-factor authentication request."""

    model_config = ConfigDict(from_attributes=True)

    challenge_token: str = Field(..., description="Challenge token from login")
    code: str = Field(
        ..., min_length=6, max_length=8, description="2FA code or backup code"
    )


class UserResponse(BaseModel):
    """User information response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="User ID")
    username: str = Field(..., description="Username")
    email: Optional[str] = Field(None, description="Email (only for own user)")
    avatar_url: Optional[str] = Field(None, description="Avatar URL")
    created_at: int = Field(..., description="Account creation timestamp")
    email_verified: bool = Field(False, description="Email verification status")
    totp_enabled: bool = Field(False, description="2FA enabled status")
    age_verified: bool = Field(False, description="Age verification status")
    badges: List[str] = Field(default_factory=list, description="User badges")
    deletion_status: str = Field("active", description="Account deletion status")
    deletion_at: Optional[int] = Field(None, description="Scheduled deletion timestamp")


class SessionResponse(BaseModel):
    """Session information response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="Session ID")
    device_id: Optional[SnowflakeID] = Field(default=None, description="Device ID")
    ip_address: Optional[str] = Field(default=None, description="IP address")
    user_agent: Optional[str] = Field(default=None, description="User agent")
    created_at: int = Field(..., description="Session creation timestamp")
    expires_at: int = Field(..., description="Session expiration timestamp")
    last_activity: int = Field(..., description="Last activity timestamp")
    current: bool = Field(False, description="Whether this is the current session")


class LoginResponse(BaseModel):
    """Login response.

    M9: ``token`` is the raw session bearer and is present SOLELY when the
    caller explicitly opts in with ``X-Plexichat-Token-Mode: bearer``
    (non-browser clients that cannot persist cookies). Browser cookie
    flows receive ``token=None`` plus a ``status`` marker and
    ``expires_in`` (session lifetime in seconds, mirroring the HttpOnly
    ``plexichat_token`` cookie Max-Age) — the credential travels only in
    the ``Set-Cookie`` header, never in JS-readable JSON.
    """

    model_config = ConfigDict(from_attributes=True)

    status: str = Field(..., description="Login status: success, two_factor_required")
    token: Optional[str] = Field(
        default=None,
        description=(
            "Session token — present ONLY for explicit non-browser opt-in "
            "(X-Plexichat-Token-Mode: bearer); None for cookie flows where "
            "the HttpOnly cookie is the credential"
        ),
    )
    user: Optional[UserResponse] = Field(
        default=None, description="User info (if success)"
    )
    challenge_token: Optional[str] = Field(
        default=None, description="2FA challenge token"
    )
    methods: Optional[List[str]] = Field(
        default=None, description="Available 2FA methods"
    )
    expires_in: Optional[int] = Field(
        default=None,
        description=(
            "Session lifetime in seconds on success (mirrors the HttpOnly "
            "cookie Max-Age); 2FA challenge TTL when status is "
            "two_factor_required"
        ),
    )


class TokenResponse(BaseModel):
    """Token validation response."""

    model_config = ConfigDict(from_attributes=True)

    valid: bool = Field(..., description="Token validity")
    user_id: Optional[SnowflakeID] = Field(None, description="User ID")
    token_type: Optional[str] = Field(None, description="Token type: user, bot")
    expires_at: Optional[int] = Field(None, description="Token expiration timestamp")


class TwoFactorStatusResponse(BaseModel):
    """Two-factor authentication status response."""

    model_config = ConfigDict(from_attributes=True)

    enabled: bool = Field(..., description="Whether 2FA is enabled")
    backup_codes_remaining: int = Field(
        ..., description="Number of backup codes remaining"
    )


class TwoFactorSetupRequest(BaseModel):
    """Request to setup 2FA."""

    model_config = ConfigDict(from_attributes=True)

    password: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="Current password for confirmation",
    )


class TwoFactorSetupResponse(BaseModel):
    """Setup data for 2FA."""

    model_config = ConfigDict(from_attributes=True)

    secret: str = Field(..., description="2FA secret key")
    qr_uri: str = Field(..., description="QR code URI for authenticator app")
    backup_codes: List[str] = Field(default_factory=list, description="Backup codes")


class TwoFactorConfirmRequest(BaseModel):
    """Request to confirm 2FA setup."""

    model_config = ConfigDict(from_attributes=True)

    code: str = Field(
        ..., min_length=6, max_length=6, description="TOTP code from authenticator app"
    )


class TwoFactorDisableRequest(BaseModel):
    """Request to disable 2FA."""

    model_config = ConfigDict(from_attributes=True)

    password: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="Current password",
    )
    code: str = Field(
        ..., min_length=6, max_length=8, description="Current TOTP code or backup code"
    )


class SensitiveActionConfirm(BaseModel):
    """Optional fresh-credential confirmation for a sensitive auth action.

    Used as an optional DELETE body so clients that send nothing still reach
    the route and receive the uniform 401 step-up error instead of a 422.
    """

    model_config = ConfigDict(from_attributes=True)

    confirm_password: Optional[str] = Field(
        None,
        max_length=200,
        description="Current account password to confirm the action",
    )


class RevokeAllSessionsRequest(BaseModel):
    """Request to revoke all sessions."""

    model_config = ConfigDict(from_attributes=True)

    except_current: bool = Field(
        True, description="Whether to keep the current session"
    )
    # Revoking every session is an authority-destroying mutation: a stolen
    # session alone must not be able to lock the owner out. Optional so older
    # clients reach the route and get the uniform 401 step-up error.
    confirm_password: Optional[str] = Field(None, max_length=200)


class RevokeAllSessionsResponse(BaseModel):
    """Response for revoking all sessions."""

    model_config = ConfigDict(from_attributes=True)

    success: bool = Field(..., description="Whether the operation was successful")
    revoked_count: int = Field(..., description="Number of sessions revoked")


class PasswordRequirementsResponse(BaseModel):
    """Password requirements policy."""

    model_config = ConfigDict(from_attributes=True)

    min_length: int = Field(..., description="Minimum password length")
    max_length: int = Field(..., description="Maximum password length")
    require_uppercase: bool = Field(
        ..., description="Whether an uppercase letter is required"
    )
    require_lowercase: bool = Field(
        ..., description="Whether a lowercase letter is required"
    )
    require_digit: bool = Field(..., description="Whether a digit is required")
    require_special: bool = Field(
        ..., description="Whether a special character is required"
    )
    age_gate_enabled: bool = Field(False, description="Whether age gate is enabled")
    age_verification_type: str = Field(
        "boolean", description="Type of age verification: boolean or dob"
    )
    minimum_age: Optional[int] = Field(
        None, description="Minimum age required if age gate is enabled"
    )
    docs_enabled: bool = Field(
        False, description="Whether server-side documentation is enabled"
    )


class OAuthLoginResponse(BaseModel):
    """OAuth login initiation response."""

    model_config = ConfigDict(from_attributes=True)

    url: str = Field(..., description="OAuth authorization URL")
    auth_url: str = Field(
        ...,
        description="OAuth authorization URL (alias of ``url``; the canonical "
        "field web clients consume)",
    )
    state: str = Field(
        ...,
        description="CSRF state token (bound to an HttpOnly cookie set alongside)",
    )


class PasswordResetRequest(BaseModel):
    """Request to initiate password reset."""

    model_config = ConfigDict(from_attributes=True)

    email: EmailStr = Field(..., description="Account email address")


class PasswordResetConfirm(BaseModel):
    """Request to reset password with token."""

    model_config = ConfigDict(from_attributes=True)

    token: str = Field(..., description="Reset token from email")
    new_password: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="New password",
    )


class OAuthCallbackRequest(BaseModel):
    """OAuth callback completion request."""

    model_config = ConfigDict(from_attributes=True)

    code: str = Field(..., description="OAuth authorization code")
    state: str = Field(..., description="CSRF state token")
    redirect_uri: HttpUrl = Field(..., min_length=1, description="OAuth redirect URI")
    code_verifier: Optional[str] = Field(
        None, description="PKCE code verifier (required if PKCE was used)"
    )


class WsTicketResponse(BaseModel):
    """Short-lived single-use WebSocket gateway ticket."""

    model_config = ConfigDict(from_attributes=True)

    ticket: str = Field(..., description="Gateway ticket (wst.* format)")
    expires_in: int = Field(..., description="Ticket lifetime in seconds")


# === Passkey (WebAuthn/FIDO2) Schemas ===


class PasskeyRegisterOptionsRequest(BaseModel):
    """Request passkey registration options."""

    model_config = ConfigDict(from_attributes=True)

    device_name: Optional[str] = Field(
        None, description="User-friendly device name (e.g., 'My YubiKey')"
    )


class PasskeyRegisterOptionsResponse(BaseModel):
    """Passkey registration options response."""

    model_config = ConfigDict(from_attributes=True)

    challenge_id: str = Field(..., description="Challenge ID for this registration")
    options: dict = Field(
        ..., description="WebAuthn PublicKeyCredentialCreationOptions as dict"
    )


class PasskeyRegisterRequest(BaseModel):
    """Complete passkey registration."""

    model_config = ConfigDict(from_attributes=True)

    challenge_id: str = Field(..., description="Challenge ID from options request")
    credential: dict = Field(..., description="WebAuthn PublicKeyCredential response")
    # Enrolling a passkey adds a durable phishing-resistant credential that
    # survives a password change, so a stolen session alone must not complete
    # it. Optional so older clients reach the route and get the uniform 401.
    confirm_password: Optional[str] = Field(None, max_length=200)


class PasskeyAuthenticateOptionsRequest(BaseModel):
    """Request passkey authentication options."""

    model_config = ConfigDict(from_attributes=True)

    username: Optional[UIText] = Field(
        None,
        description="Username to filter credentials (omit for usernameless/discoverable credential)",
    )


class PasskeyAuthenticateOptionsResponse(BaseModel):
    """Passkey authentication options response."""

    model_config = ConfigDict(from_attributes=True)

    challenge_id: str = Field(..., description="Challenge ID for this authentication")
    options: dict = Field(
        ..., description="WebAuthn PublicKeyCredentialRequestOptions as dict"
    )


class PasskeyAuthenticateRequest(BaseModel):
    """Complete passkey authentication."""

    model_config = ConfigDict(from_attributes=True)

    challenge_id: str = Field(..., description="Challenge ID from options request")
    credential: dict = Field(..., description="WebAuthn PublicKeyCredential response")


class PasskeyResponse(BaseModel):
    """Passkey information response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="Passkey ID")
    credential_id: str = Field(..., description="WebAuthn credential ID (base64url)")
    device_name: Optional[str] = Field(None, description="User-friendly device name")
    device_type: Optional[str] = Field(
        None, description="Device type: 'platform' or 'cross-platform'"
    )
    created_at: int = Field(..., description="Registration timestamp")
    last_used_at: Optional[int] = Field(
        None, description="Last authentication timestamp"
    )
    backed_up: bool = Field(False, description="Whether credential is synced/backed up")
    revoked: bool = Field(False, description="Whether credential is revoked")


class PasskeyRenameRequest(BaseModel):
    """Rename a passkey."""

    model_config = ConfigDict(from_attributes=True)

    name: UIText = Field(
        ..., min_length=1, max_length=100, description="New device name"
    )
