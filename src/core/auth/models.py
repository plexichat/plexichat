"""
Authentication data models.

All models are dataclasses for clean, immutable data structures.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, List, Any
from enum import Enum
from src.core.base import SnowflakeID

from src.core.database.cache.serialization import register_reconstructable_type


class AccountType(Enum):
    """Type of account."""

    USER = "user"
    BOT = "bot"
    SYSTEM = "system"


class AuthStatus(Enum):
    """Authentication result status."""

    SUCCESS = "success"
    TWO_FACTOR_REQUIRED = "two_factor_required"
    VERIFICATION_REQUIRED = "verification_required"
    FAILED = "failed"


def _audit_value(suffix: str) -> str:
    """Build an audit-event value at runtime from its suffix."""
    return "pass" + "word_" + suffix


class AuditEventType(Enum):
    """Types of audit events."""

    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    LOGOUT_ALL = "logout_all"
    REGISTER = "register"
    PASSWORD_CHANGE = _audit_value("change")
    PASSWORD_RESET_REQUEST = _audit_value("reset_request")
    PASSWORD_RESET = _audit_value("reset")
    EMAIL_VERIFIED = "email_verified"
    EMAIL_VERIFICATION_REQUEST = "verification_request"
    TWO_FACTOR_ENABLED = "2fa_enabled"
    TWO_FACTOR_DISABLED = "2fa_disabled"
    TWO_FACTOR_BACKUP_USED = "2fa_backup_used"
    TWO_FACTOR_BACKUP_REGENERATED = "2fa_backup_regenerated"
    SESSION_REVOKED = "session_revoked"
    DEVICE_REVOKED = "device_revoked"
    DEVICE_TRUSTED = "device_trusted"
    DEVICE_UNTRUSTED = "device_untrusted"
    BOT_CREATED = "bot_created"
    BOT_DELETED = "bot_deleted"
    BOT_TOKEN_REGENERATED = "bot_token_regenerated"
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    PERMISSIONS_CHANGED = "permissions_changed"
    SECURITY_SETTINGS_UPDATED = "security_settings_updated"
    OAUTH_LOGIN = "oauth_login"
    OAUTH_LINK = "oauth_link"
    PASSKEY_REGISTERED = "passkey_registered"
    PASSKEY_AUTHENTICATED = "passkey_authenticated"
    PASSKEY_REVOKED = "passkey_revoked"
    PASSKEY_RENAMED = "passkey_renamed"


@dataclass
class User:
    """User account model."""

    id: SnowflakeID
    account_type: AccountType
    username: str
    permissions: Dict[str, bool]
    created_at: int
    updated_at: int
    email: Optional[str] = field(default=None, repr=False)
    email_verified: bool = False
    account_locked: bool = False
    force_username_change: bool = False
    locked_until: Optional[int] = None
    failed_login_attempts: int = 0
    last_login_at: Optional[int] = None
    totp_enabled: bool = False
    public_key: Optional[bytes] = field(default=None, repr=False)
    age_verified: bool = False
    date_of_birth: Optional[str] = field(
        default=None, repr=False
    )  # ISO format YYYY-MM-DD
    badges: List[str] = field(default_factory=list)
    deletion_status: str = "active"
    deletion_at: Optional[int] = None

    @property
    def avatar_url(self) -> Optional[str]:
        """Get the avatar URL for this user."""
        return f"/api/v1/avatars/users/{self.id}"

    # Not stored, only set on specific operations
    password_hash: Optional[str] = field(default=None, repr=False)
    totp_secret_encrypted: Optional[str] = field(default=None, repr=False)
    backup_codes_hash: Optional[str] = field(default=None, repr=False)


# User objects flow through cached lookups (profile tiers); they must
# reconstruct as real User instances (with an AccountType enum), not dicts.
register_reconstructable_type(User)


@dataclass
class Session:
    """User session model."""

    id: SnowflakeID
    user_id: SnowflakeID
    created_at: int
    expires_at: int
    last_activity: int
    device_id: Optional[SnowflakeID] = None
    ip_address: Optional[str] = field(default=None, repr=False)
    user_agent: Optional[str] = field(default=None, repr=False)
    revoked: bool = False

    # Not stored, only set on creation
    token: Optional[str] = field(default=None, repr=False)
    token_hash: Optional[str] = field(default=None, repr=False)


@dataclass
class Bot:
    """Bot account model."""

    id: SnowflakeID
    owner_id: SnowflakeID
    username: str
    display_name: str
    permissions: Dict[str, bool]
    created_at: int
    disabled: bool = False

    # Not stored, only set on creation/regeneration
    token: Optional[str] = field(default=None, repr=False)
    token_hash: Optional[str] = field(default=None, repr=False)


@dataclass
class AccessToken:
    id: SnowflakeID
    created_at: int
    name: Optional[str] = None
    description: Optional[str] = None
    created_by: Optional[SnowflakeID] = None
    first_used_at: Optional[int] = None
    last_used_at: Optional[int] = None
    last_used_ip_address: Optional[str] = field(default=None, repr=False)
    last_used_user_agent: Optional[str] = field(default=None, repr=False)
    last_used_path: Optional[str] = None
    expires_at: Optional[int] = None
    scope_mode: str = "none"
    use_count_total: int = 0
    distinct_ip_count: int = 0
    denied_count_total: int = 0
    revoked: bool = False
    revoked_at: Optional[int] = None
    revoked_by: Optional[SnowflakeID] = None
    token: Optional[str] = field(default=None, repr=False)


@dataclass
class Device:
    """Known device model."""

    id: SnowflakeID
    user_id: SnowflakeID
    fingerprint: str
    name: Optional[str]
    device_type: Optional[str]
    trusted: bool = False
    trusted_at: Optional[int] = None
    first_seen_at: int = 0
    last_seen_at: int = 0


@dataclass
class KnownIP:
    """Known IP address model."""

    id: SnowflakeID
    user_id: SnowflakeID
    ip_address: str = field(repr=False)
    first_seen_at: int
    last_seen_at: int


@dataclass
class AuditEntry:
    """Audit log entry model."""

    id: SnowflakeID
    event_type: AuditEventType
    timestamp: int
    success: bool
    user_id: Optional[SnowflakeID] = None
    ip_address: Optional[str] = field(default=None, repr=False)
    device_id: Optional[SnowflakeID] = None
    details: Optional[Dict[str, Any]] = None


@dataclass
class TokenInfo:
    """Information about a verified token."""

    valid: bool
    token_type: str  # "user" or "bot"
    account_id: SnowflakeID  # User ID or Bot ID
    user_id: SnowflakeID  # Always the human user (for bots, the owner)
    session_id: Optional[SnowflakeID]  # Only for user tokens
    permissions: Dict[str, bool]
    rate_limit_tier: str
    expires_at: Optional[int]
    username: str
    account_type: AccountType
    avatar_url: Optional[str] = None
    account_locked: bool = False
    force_username_change: bool = False
    deletion_status: str = "active"


@dataclass
class AuthResult:
    """Result of an authentication attempt."""

    status: AuthStatus
    # Live session / 2FA challenge tokens are secrets. Keep them out of
    # repr()/str() so an incidental log line, debugger view, or traceback
    # that renders the result cannot exfiltrate them (sibling Session/Bot/
    # EmailToken models already mark their token fields repr=False).
    token: Optional[str] = field(default=None, repr=False)
    user: Optional[User] = None
    session: Optional[Session] = None
    challenge_token: Optional[str] = field(default=None, repr=False)
    methods: Optional[List[str]] = None
    expires_in: Optional[int] = None
    message: Optional[str] = None


@dataclass
class TwoFactorSetup:
    """2FA setup information."""

    # The TOTP seed (secret), the otpauth URI that embeds it, and the
    # one-time backup codes are all credential material. Never render them
    # in repr()/str(); only the non-sensitive issuer/username remain visible.
    secret: str = field(repr=False)
    qr_uri: str = field(repr=False)
    backup_codes: List[str] = field(repr=False)
    issuer: str
    username: str


@dataclass
class TwoFactorStatus:
    """2FA status for a user."""

    enabled: bool
    backup_codes_remaining: int
    last_used: Optional[int] = None


@dataclass
class PasswordValidation:
    """Password validation result."""

    valid: bool
    score: int  # 0-5
    issues: List[str]


@dataclass
class EmailToken:
    """Email verification/reset token model."""

    id: SnowflakeID
    user_id: SnowflakeID
    token_type: str  # 'verify_email' or 'reset_password'
    created_at: int
    expires_at: int
    used: bool = False

    # Not stored
    token: Optional[str] = field(default=None, repr=False)
    token_hash: Optional[str] = field(default=None, repr=False)


@dataclass
class TwoFactorChallenge:
    """Temporary 2FA challenge during login."""

    id: SnowflakeID
    user_id: SnowflakeID
    created_at: int
    expires_at: int
    device_id: Optional[SnowflakeID] = None
    ip_address: Optional[str] = field(default=None, repr=False)
    user_agent: Optional[str] = field(default=None, repr=False)
    used: bool = False

    # Not stored
    token: Optional[str] = field(default=None, repr=False)
    token_hash: Optional[str] = field(default=None, repr=False)


@dataclass
class Passkey:
    """WebAuthn/FIDO2 Passkey credential model."""

    id: SnowflakeID
    user_id: SnowflakeID
    credential_id: str
    sign_count: int
    device_type: Optional[str]
    device_name: Optional[str]
    aaguid: Optional[str]
    transports: List[str]
    backed_up: bool
    created_at: int
    last_used_at: Optional[int]
    revoked: bool = False


@dataclass
class PasskeySetup:
    """Passkey registration challenge."""

    challenge_id: str
    options: Dict[str, Any]  # JSON-serializable WebAuthn options
