"""
AuthManager protocol class.

Declares all shared attributes and methods that auth mixins access via self
but are defined on sibling mixins or the parent AuthManager class.

Each mixin inherits from this class so pyright can resolve cross-mixin
attribute access without static suppression comments.
"""

from typing import Any, Optional, Dict

from ..models import User, Session, TokenInfo, TwoFactorChallenge


class AuthManagerProtocol:
    _db: Any = None
    crypto: Any = None
    _config: Dict[str, Any] = {}
    email_sender: Any = None

    def _send_verification_email(self, user_id: int, email: str) -> bool:
        # Implemented by RegistrationMixin; declared here so other mixins
        # (e.g. the profile mixin's post-change re-verification) type-check.
        raise NotImplementedError

    def _email_on_file(self, user_id: int) -> Optional[str]:
        # Implemented by RegistrationMixin; the password-reset and resend
        # paths deliver to the stored address instead of the request string.
        raise NotImplementedError

    def _invalidate_trusted_devices(self, user_id: int) -> None:
        # Implemented by PasswordMixin; the two-factor recovery paths revoke
        # trusted devices alongside the credentials they reset.
        raise NotImplementedError

    def _revoke_oauth_tokens(self, user_id: int) -> None:
        # Implemented by PasswordMixin; declared here for the same reason.
        raise NotImplementedError

    def _revoke_oauth_codes(self, user_id: int) -> None:
        # Implemented by PasswordMixin; declared here for the same reason.
        raise NotImplementedError

    def revoke_session(
        self, user_id: int, session_id: int, *, require_live: bool = False
    ) -> bool:
        # Implemented by the session-lifecycle mixin; the rotation path revokes
        # the old session before minting its replacement, with
        # ``require_live=True`` so it cannot mint over a concurrently revoked
        # row.
        raise NotImplementedError

    blacklist: Any = None
    deletion_log: Any = None
    passkeys: Any = None
    # Precomputed dummy Argon2id hash (set by AuthManager.__init__) used to
    # equalize response timing on the user-not-found path.
    _dummy_password_hash: str = ""

    def _get_timestamp(self) -> int: ...
    def _generate_id(self) -> int: ...
    def _log_audit(
        self,
        event_type: Any,
        user_id: Optional[int],
        success: bool,
        ip_address: Optional[str] = None,
        device_id: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None: ...
    def _track_ip(self, user_id: int, ip: str) -> None: ...
    def _track_device(self, user_id: int, info: Dict) -> int: ...
    def is_trusted_device(self, user_id: int, fingerprint: Optional[str]) -> bool: ...
    def _ensure_trusted_device_columns(self) -> None: ...
    def trust_device(self, user_id: int, fingerprint: Optional[str]) -> bool: ...
    def untrust_device(self, user_id: int, fingerprint: Optional[str]) -> bool: ...
    def _encrypt_ua(self, ua: Optional[str], context: str) -> Optional[str]: ...
    def _ua_index(self, ua: Optional[str]) -> Optional[str]: ...
    def _json_loads(self, data: str) -> Any: ...

    def get_user(self, user_id: int) -> Optional[User]: ...
    def _verify_ws_ticket(
        self,
        parsed: Dict[str, Any],
        ip_address: Optional[str],
        user_agent: Optional[str] = None,
    ) -> TokenInfo: ...
    def _session_expire_hours(
        self,
        user_id: int,
        device_id: Optional[int],
        sessions_config: Dict[str, Any],
    ) -> int: ...
    def _device_is_trusted_by_id(self, user_id: int, device_id: int) -> bool: ...
    def _create_session(
        self,
        user_id: int,
        device_id: Optional[int],
        ip: Optional[str],
        ua: Optional[str],
    ) -> Session: ...
    def _create_2fa_challenge(
        self,
        user_id: int,
        device_id: Optional[int],
        ip: Optional[str],
        ua: Optional[str],
    ) -> TwoFactorChallenge: ...
    def _check_and_record_2fa_attempt(
        self, user_id: int, max_attempts: int = 5, window_seconds: int = 300
    ) -> None: ...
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
    ) -> User: ...
    def logout_all(self, user_id: int, except_token: Optional[str] = None) -> int: ...
    def has_capability(self, token_info: TokenInfo, capability: str) -> bool: ...
