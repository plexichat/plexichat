"""
Dataclasses for admin authentication.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AdminLoginResult:
    """Result of admin login attempt."""

    success: bool
    # These are live credentials (session token, TOTP seed/QR URI, and the
    # second-factor challenge token). Every other credential-bearing dataclass
    # in the codebase marks its secret fields ``repr=False``; without it a
    # routine ``repr(result)``/``str(result)`` in a debug log or traceback
    # writes the credentials verbatim to the log sink.
    token: Optional[str] = field(default=None, repr=False)
    user_id: Optional[int] = None
    requires_otp_setup: bool = False
    otp_secret: Optional[str] = field(default=None, repr=False)
    otp_qr_uri: Optional[str] = field(default=None, repr=False)
    requires_otp_verify: bool = False
    challenge_token: Optional[str] = field(default=None, repr=False)
    error: Optional[str] = None
    rate_limited: bool = False
    requires_password_change: bool = False


@dataclass
class AdminSecurityStatus:
    """Current admin account security posture."""

    admin_id: int
    username: str
    email: Optional[str]
    created_at: int
    last_login: Optional[int]
    otp_required: bool
    otp_enabled: bool
    must_setup_otp: bool
    backup_codes_remaining: int
