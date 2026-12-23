"""
Passkey (WebAuthn/FIDO2) authentication module.

This module handles passkey registration, authentication, listing, revocation, and renaming.
"""

from typing import Optional, Dict, List, Any

import contextlib
import base64
import importlib.util
import json
import os
import secrets
from dataclasses import dataclass

import utils.config as config
import utils.logger as logger

from src.utils.encryption import EncryptionManager
from src.core.base import timestamp_ms, generate_id

from ._lazy import _get_auth_manager
from .tokens import is_expired


def generate_passkey_registration_options(
    user_id: int, device_name: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    return (
        _get_auth_manager()
        .get_instance()
        .generate_passkey_registration_options(user_id, device_name)
    )


def verify_passkey_registration(
    user_id: int,
    challenge_id: str,
    credential_response: Dict[str, Any],
    ip_address: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    return (
        _get_auth_manager()
        .get_instance()
        .verify_passkey_registration(
            user_id, challenge_id, credential_response, ip_address
        )
    )


def generate_passkey_authentication_options(
    username: Optional[str] = None,
) -> Dict[str, Any]:
    return (
        _get_auth_manager()
        .get_instance()
        .generate_passkey_authentication_options(username)
    )


def verify_passkey_authentication(
    challenge_id: str,
    credential_response: Dict[str, Any],
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
):
    return (
        _get_auth_manager()
        .get_instance()
        .verify_passkey_authentication(
            challenge_id, credential_response, ip_address, user_agent
        )
    )


def list_passkeys(user_id: int) -> List[Dict[str, Any]]:
    return _get_auth_manager().get_instance().list_passkeys(user_id)


def revoke_passkey(
    user_id: int, passkey_id: int, ip_address: Optional[str] = None
) -> bool:
    return (
        _get_auth_manager()
        .get_instance()
        .revoke_passkey(user_id, passkey_id, ip_address)
    )


def rename_passkey(user_id: int, passkey_id: int, new_name: str) -> bool:
    return (
        _get_auth_manager().get_instance().rename_passkey(user_id, passkey_id, new_name)
    )


# The WebAuthn dependency is optional and expensive to import: it drags in
# cryptography/OpenSSL, cbor2, pyasn1 and friends, and this module is imported
# by the auth package on every process start -- long before any passkey
# ceremony. Probe for the package cheaply here and load its symbols on first
# use instead. WEBAUTHN_AVAILABLE keeps its historical meaning (False when the
# library is missing); the symbol names stay module attributes so callers and
# tests can keep patching them, and the loader never overwrites a value that
# was already set.
try:
    WEBAUTHN_AVAILABLE = importlib.util.find_spec("webauthn") is not None
except (ImportError, ValueError):
    WEBAUTHN_AVAILABLE = False

generate_authentication_options: Any = None
generate_registration_options: Any = None
verify_authentication_response: Any = None
verify_registration_response: Any = None
options_to_json: Any = None
AttestationConveyancePreference: Any = None
AuthenticatorSelectionCriteria: Any = None
PublicKeyCredentialDescriptor: Any = None
ResidentKeyRequirement: Any = None
UserVerificationRequirement: Any = None

# Every symbol the lazy loader must provide. Tests patch a single name and
# monkeypatch restores the original ``None`` placeholder afterwards while the
# loaded flag stays set, so the flag alone cannot prove the module state is
# complete; re-check the names on each call instead of trusting it blindly.
_WEBAUTHN_SYMBOL_NAMES = (
    "generate_authentication_options",
    "generate_registration_options",
    "verify_authentication_response",
    "verify_registration_response",
    "options_to_json",
    "AttestationConveyancePreference",
    "AuthenticatorSelectionCriteria",
    "PublicKeyCredentialDescriptor",
    "ResidentKeyRequirement",
    "UserVerificationRequirement",
)

_webauthn_symbols_loaded = False


def _ensure_webauthn_symbols() -> None:
    """Import the ``webauthn`` symbols on first passkey ceremony use."""
    global _webauthn_symbols_loaded, WEBAUTHN_AVAILABLE
    global generate_authentication_options, generate_registration_options
    global verify_authentication_response, verify_registration_response
    global options_to_json, AttestationConveyancePreference
    global AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor
    global ResidentKeyRequirement, UserVerificationRequirement

    if _webauthn_symbols_loaded and all(
        globals()[name] is not None for name in _WEBAUTHN_SYMBOL_NAMES
    ):
        return

    try:
        import webauthn
        from webauthn.helpers import options_to_json as _options_to_json
        from webauthn.helpers import structs as _structs
    except ImportError:
        WEBAUTHN_AVAILABLE = False
        try:
            logger.warning("webauthn library not installed. Passkey support disabled.")
        except RuntimeError:
            # Logger not configured yet; the notice is best-effort and
            # passkey calls raise at use time.
            pass
        return

    resolved = {
        "generate_authentication_options": webauthn.generate_authentication_options,
        "generate_registration_options": webauthn.generate_registration_options,
        "verify_authentication_response": webauthn.verify_authentication_response,
        "verify_registration_response": webauthn.verify_registration_response,
        "options_to_json": _options_to_json,
        "AttestationConveyancePreference": _structs.AttestationConveyancePreference,
        "AuthenticatorSelectionCriteria": _structs.AuthenticatorSelectionCriteria,
        "PublicKeyCredentialDescriptor": _structs.PublicKeyCredentialDescriptor,
        "ResidentKeyRequirement": _structs.ResidentKeyRequirement,
        "UserVerificationRequirement": _structs.UserVerificationRequirement,
    }
    for name, value in resolved.items():
        if globals()[name] is None:
            globals()[name] = value
    _webauthn_symbols_loaded = True


@dataclass
class PasskeyCredential:
    """Stored passkey credential."""

    id: int
    user_id: int
    credential_id: str
    credential_public_key: bytes
    sign_count: int
    device_type: Optional[str]
    device_name: Optional[str]
    aaguid: Optional[str]
    transports: List[str]
    backed_up: bool
    created_at: int
    last_used_at: Optional[int]
    revoked: bool


@dataclass
class RegistrationOptions:
    """WebAuthn registration options for client."""

    challenge_id: str
    rp_id: str
    rp_name: str
    user_id: str  # WebAuthn user handle
    user_name: str
    challenge: bytes
    options_dict: Dict[str, Any]


@dataclass
class AuthenticationOptions:
    """WebAuthn authentication options for client."""

    challenge_id: str
    rp_id: str
    challenge: bytes
    options_dict: Dict[str, Any]


def _is_genuine_challenge_owner(owner_id: Any, user_id: Any) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves owner.

    ``verify_registration`` used a loose ``challenge_row["user_id"] != user_id``
    comparison against the authoritative ``auth_passkey_challenges.user_id``
    column. A malformed-but-coercible value there (a float id such as ``7.0``,
    or ``True``) compares equal to a *different* caller's genuine integer id,
    so that caller is treated as the challenge owner and can complete WebAuthn
    registration on a challenge issued to somebody else. Require a genuine
    integer from the row and fail closed otherwise. ``type()`` (not
    ``isinstance``) also rejects ``bool``, an ``int`` subclass.
    """
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


class PasskeyManager:
    """Manages WebAuthn/FIDO2 passkey operations."""

    def __init__(self, db, crypto: Optional[EncryptionManager] = None):
        """Initialize the passkey manager.

        Args:
            db: Database instance
            crypto: Optional shared EncryptionManager (avoids double argon2 cost)
        """
        self._db = db
        self._crypto = crypto if crypto is not None else EncryptionManager()
        self._config = config.get("authentication", {}).get("passkeys", {})
        self._challenge_ttl = self._config.get("challenge_ttl_seconds", 300)
        # Schema bootstrap is a one-time cost: table/index DDL plus the two
        # ``column_exists`` catalogue probes used to run on every challenge
        # issuance (both the registration and authentication-options routes).
        # The schema is process-lifetime stable, so remember the first success
        # and skip the roundtrips on subsequent calls.
        self._tables_ensured = False

        # Get RP configuration
        # SECURITY/CONFIG: rp_id and origin MUST be set explicitly for
        # production. When behind a TLS-terminating proxy (nginx, Cloudflare),
        # the origin seen by the browser is https://<public-host> while the
        # app's direct host may be localhost. Set:
        #   authentication.passkeys.rp_id: "example.com"
        #   authentication.passkeys.origin: "https://example.com"
        # or env PASSKEY_RP_ID / PASSKEY_ORIGIN. Defaults use http://localhost
        # and will fail closed (verification rejects) if mismatched. The server
        # host default is intentionally not https so misconfiguration is visible.
        # Always use https origin in production; http is only for plain-HTTP dev.
        server_config = config.get("server", {})
        self._rp_name = self._config.get("rp_name", "Plexichat")
        self._rp_id = self._config.get("rp_id", server_config.get("host", "localhost"))

        if not WEBAUTHN_AVAILABLE:
            logger.error(
                "PasskeyManager initialized but webauthn library not available"
            )

    def _get_timestamp(self) -> int:
        """Get current Unix timestamp in milliseconds."""
        return timestamp_ms()

    def _generate_id(self) -> int:
        """Generate a snowflake ID."""
        return generate_id()

    def _base64url_encode(self, data: bytes) -> str:
        """Base64url encode bytes without padding."""
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def _base64url_decode(self, data: str) -> bytes:
        """Base64url decode string with padding restoration."""
        padding = 4 - len(data) % 4
        if padding != 4:
            data += "=" * padding
        return base64.urlsafe_b64decode(data)

    def is_available(self) -> bool:
        """Check if passkey support is available."""
        return WEBAUTHN_AVAILABLE

    def _ensure_tables(self) -> None:
        """Ensure passkey tables exist (once per manager instance)."""
        if not WEBAUTHN_AVAILABLE:
            return
        if self._tables_ensured:
            return

        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_passkeys (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                credential_id TEXT NOT NULL,
                credential_public_key BLOB NOT NULL,
                sign_count INTEGER DEFAULT 0,
                device_type TEXT,
                device_name TEXT,
                aaguid TEXT,
                transports TEXT,
                backed_up INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE,
                UNIQUE(credential_id)
            )
            """
        )

        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_passkey_challenges (
                id INTEGER PRIMARY KEY,
                challenge_id TEXT UNIQUE NOT NULL,
                user_id INTEGER,
                challenge_type TEXT NOT NULL,
                challenge BLOB NOT NULL,
                device_name TEXT,
                expires_at INTEGER NOT NULL,
                used INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL
            )
            """
        )

        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_auth_passkeys_user ON auth_passkeys(user_id)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_auth_passkeys_credential ON auth_passkeys(credential_id)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_auth_passkey_challenges_expires ON auth_passkey_challenges(expires_at)"
        )

        # Additive columns for installations whose auth_users predates
        # passkeys. Check the catalogue first: running the ALTER and swallowing
        # its failure logs an error on every startup (the database layer logs
        # each failed statement), which made a healthy boot look broken.
        column_exists = getattr(self._db, "column_exists", None)
        for column, definition in (
            ("passkey_enabled", "INTEGER DEFAULT 0"),
            ("webauthn_user_handle", "TEXT"),
        ):
            if column_exists is not None and column_exists("auth_users", column):
                continue
            try:
                self._db.execute(
                    f"ALTER TABLE auth_users ADD COLUMN {column} {definition}"
                )
            except Exception:
                logger.debug(
                    "Passkey column %s on auth_users left as-is", column, exc_info=True
                )

        self._tables_ensured = True

    def generate_registration_options(
        self,
        user_id: int,
        username: str,
        device_name: Optional[str] = None,
    ) -> Optional[RegistrationOptions]:
        """Generate WebAuthn registration options for a user."""
        if not WEBAUTHN_AVAILABLE:
            raise RuntimeError("webauthn library not installed")
        _ensure_webauthn_symbols()

        self._ensure_tables()

        user_row = self._db.fetch_one(
            "SELECT webauthn_user_handle FROM auth_users WHERE id = ?", (user_id,)
        )
        webauthn_user_handle = user_row["webauthn_user_handle"] if user_row else None
        if not webauthn_user_handle:
            webauthn_user_handle = self._base64url_encode(os.urandom(32))
            self._db.execute(
                "UPDATE auth_users SET webauthn_user_handle = ? WHERE id = ?",
                (webauthn_user_handle, user_id),
            )

        existing_creds = self._db.fetch_all(
            "SELECT credential_id FROM auth_passkeys WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )
        exclude_credentials = []
        for row in existing_creds:
            cred_id = row["credential_id"]
            exclude_credentials.append(
                PublicKeyCredentialDescriptor(id=self._base64url_decode(cred_id))
            )

        challenge = os.urandom(32)
        challenge_id = secrets.token_urlsafe(16)
        expires_at = self._get_timestamp() + (self._challenge_ttl * 1000)

        self._db.execute(
            """
            INSERT INTO auth_passkey_challenges
            (id, challenge_id, user_id, challenge_type, challenge, device_name, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self._generate_id(),
                challenge_id,
                user_id,
                "registration",
                challenge,
                device_name,
                expires_at,
                self._get_timestamp(),
            ),
        )

        options = generate_registration_options(
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_id=webauthn_user_handle.encode(),
            user_name=username,
            user_display_name=username,
            challenge=challenge,
            exclude_credentials=exclude_credentials,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
            attestation=AttestationConveyancePreference.DIRECT,
        )

        options_dict = json.loads(options_to_json(options=options))

        return RegistrationOptions(
            challenge_id=challenge_id,
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_id=webauthn_user_handle,
            user_name=username,
            challenge=challenge,
            options_dict=options_dict,
        )

    def verify_registration(
        self,
        user_id: int,
        challenge_id: str,
        credential_response: Dict[str, Any],
    ) -> Optional[PasskeyCredential]:
        """Complete passkey registration."""
        if not WEBAUTHN_AVAILABLE:
            raise RuntimeError("webauthn library not installed")
        _ensure_webauthn_symbols()

        challenge_row = self._db.fetch_one(
            """
            SELECT * FROM auth_passkey_challenges
            WHERE challenge_id = ? AND challenge_type = ? AND used = 0
            """,
            (challenge_id, "registration"),
        )
        if not challenge_row:
            raise ValueError("Invalid or expired challenge")

        # Fail closed on the stored expiry exactly like verify_email/reset_password:
        # a raw ``<`` comparison treats a corrupt, units-mismatched (seconds
        # instead of ms), non-numeric, or out-of-range (beyond the year-2100
        # ceiling) expiry as "not yet expired", keeping a short-lived ceremony
        # challenge live indefinitely (or raising a 500 on a non-numeric value).
        # Route it through ``is_expired`` (bounded, fail-closed parse) instead.
        if is_expired(challenge_row["expires_at"], self._get_timestamp()):
            raise ValueError("Challenge expired")

        # SECURITY: a coercible-but-non-int owner id (7.0 / True) compares
        # equal to a stranger's genuine int id and used to pass this
        # challenge-ownership gate. Only a genuine int from the
        # authoritative row may attest to challenge ownership.
        if not _is_genuine_challenge_owner(challenge_row["user_id"], user_id):
            raise ValueError("Challenge user mismatch")

        challenge = challenge_row["challenge"]
        device_name = challenge_row.get("device_name")

        try:
            verification = verify_registration_response(
                credential=credential_response,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._config.get("origin", f"https://{self._rp_id}"),
            )
        except Exception as e:
            logger.error(f"Passkey registration verification failed: {e}")
            raise ValueError(f"Registration verification failed: {e}")

        # Atomically consume the challenge only AFTER verification succeeds so
        # transient failures do not burn the challenge; the conditional update
        # also makes single-use semantics race-free.
        cursor = self._db.execute(
            "UPDATE auth_passkey_challenges SET used = 1 WHERE id = ? AND used = 0",
            (challenge_row["id"],),
        )
        consume_rowcount = getattr(cursor, "rowcount", None)
        # SEC-221: bool is an int subclass. Without the explicit bool
        # exclusion a wrapper reporting True fails open and registers a
        # credential for a challenge that LOST the single-winner claim.
        if (
            not isinstance(consume_rowcount, int)
            or isinstance(consume_rowcount, bool)
            or consume_rowcount < 1
        ):
            raise ValueError("Challenge already used")

        credential_id = self._base64url_encode(verification.credential_id)
        credential_public_key = verification.credential_public_key
        sign_count = verification.sign_count

        device_type = None
        aaguid = None
        transports = []
        backed_up = False

        if "response" in credential_response:
            response = credential_response["response"]
            if "transports" in response:
                transports = response["transports"]

        if verification.aaguid:
            aaguid = str(verification.aaguid)

        if verification.credential_device_type:
            device_type = verification.credential_device_type.value

        if verification.credential_backed_up is not None:
            backed_up = verification.credential_backed_up

        now = self._get_timestamp()
        passkey_id = self._generate_id()

        self._db.execute(
            """
            INSERT INTO auth_passkeys
            (id, user_id, credential_id, credential_public_key, sign_count,
             device_type, device_name, aaguid, transports, backed_up, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                passkey_id,
                user_id,
                credential_id,
                credential_public_key,
                sign_count,
                device_type,
                device_name or "Unknown Device",
                aaguid,
                ",".join(transports),
                1 if backed_up else 0,
                now,
            ),
        )

        self._db.execute(
            "UPDATE auth_users SET passkey_enabled = 1 WHERE id = ?",
            (user_id,),
        )

        logger.info(f"Passkey registered for user {user_id}: {credential_id[:20]}...")

        return PasskeyCredential(
            id=passkey_id,
            user_id=user_id,
            credential_id=credential_id,
            credential_public_key=credential_public_key,
            sign_count=sign_count,
            device_type=device_type,
            device_name=device_name or "Unknown Device",
            aaguid=aaguid,
            transports=transports,
            backed_up=backed_up,
            created_at=now,
            last_used_at=None,
            revoked=False,
        )

    def generate_authentication_options(
        self,
        username: Optional[str] = None,
    ) -> AuthenticationOptions:
        """Generate authentication options for passkey login."""
        if not WEBAUTHN_AVAILABLE:
            raise RuntimeError("webauthn library not installed")
        _ensure_webauthn_symbols()

        self._ensure_tables()

        challenge = os.urandom(32)
        challenge_id = secrets.token_urlsafe(16)
        expires_at = self._get_timestamp() + (self._challenge_ttl * 1000)

        allow_credentials = []
        # M7: normalize the probe so whitespace-only input follows the
        # discoverable-credential path exactly like an omitted username
        # (no per-user lookup, hence no oracle either way).
        probe = username.strip() if isinstance(username, str) else username
        if probe:
            email_index = self._crypto.blind_index(probe, "user_email")
            # Registration permits exactly one account per LOWER(username),
            # and both password-login paths resolve the principal with
            # LOWER(username) = LOWER(?). Match that rule here: a differently
            # cased spelling of the same stored name must find its real
            # passkeys instead of taking the unknown-user dummy-credential
            # branch (which made discovery disagree with every other auth path).
            user_row = self._db.fetch_one(
                "SELECT id, webauthn_user_handle FROM auth_users WHERE LOWER(username) = LOWER(?) OR email_index = ?",
                (probe, email_index),
            )
            if user_row:
                user_id = user_row["id"] if isinstance(user_row, dict) else user_row[0]
                creds = self._db.fetch_all(
                    "SELECT credential_id FROM auth_passkeys WHERE user_id = ? AND revoked = 0",
                    (user_id,),
                )
                for row in creds:
                    cred_id = row["credential_id"] if isinstance(row, dict) else row[0]
                    allow_credentials.append(
                        PublicKeyCredentialDescriptor(
                            id=self._base64url_decode(cred_id)
                        )
                    )
            else:
                # M7: same-timing dummy work for unknown users. The
                # known-user path above performs a second DB roundtrip
                # (credential lookup) plus per-credential base64 decodes;
                # without this, an unknown username returns measurably
                # faster, preserving the enumeration oracle via latency.
                # The result is discarded; cost is what matters.
                with contextlib.suppress(Exception):
                    self._db.fetch_all(
                        "SELECT credential_id FROM auth_passkeys WHERE user_id = ? AND revoked = 0",
                        (-1,),
                    )
                with contextlib.suppress(Exception):
                    self._base64url_decode(self._base64url_encode(os.urandom(32)))
            # M7: enumeration mitigation — unknown users and known users
            # with no passkeys both receive a single random dummy
            # credential, so allowCredentials shape is indistinguishable
            # from a single-credential account and the endpoint never
            # 404s on unknown users (always 200 + challenge). This is
            # unconditional: the legacy
            # authentication.passkeys.dummy_credential=false opt-out is
            # retired because disabling the dummy reintroduces the
            # username-existence oracle. Multi-credential accounts still
            # differ in count by WebAuthn design (each entry is needed
            # for authentication); the "has any passkey" oracle is
            # closed, which is what this finding covers. The endpoint
            # remains rate-limited 10/min (see api/routes/auth/passkeys.py)
            # as defense-in-depth.
            if not allow_credentials:
                dummy_id = os.urandom(32)
                allow_credentials.append(PublicKeyCredentialDescriptor(id=dummy_id))

        self._db.execute(
            """
            INSERT INTO auth_passkey_challenges
            (id, challenge_id, user_id, challenge_type, challenge, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self._generate_id(),
                challenge_id,
                None,
                "authentication",
                challenge,
                expires_at,
                self._get_timestamp(),
            ),
        )

        options = generate_authentication_options(
            rp_id=self._rp_id,
            challenge=challenge,
            allow_credentials=allow_credentials if allow_credentials else None,
            user_verification=UserVerificationRequirement.PREFERRED,
        )

        options_dict = json.loads(options_to_json(options=options))

        return AuthenticationOptions(
            challenge_id=challenge_id,
            rp_id=self._rp_id,
            challenge=challenge,
            options_dict=options_dict,
        )

    def verify_authentication(
        self,
        challenge_id: str,
        credential_response: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Complete passkey authentication."""
        if not WEBAUTHN_AVAILABLE:
            raise RuntimeError("webauthn library not installed")
        _ensure_webauthn_symbols()

        challenge_row = self._db.fetch_one(
            """
            SELECT * FROM auth_passkey_challenges
            WHERE challenge_id = ? AND challenge_type = ? AND used = 0
            """,
            (challenge_id, "authentication"),
        )
        if not challenge_row:
            raise ValueError("Invalid or expired challenge")

        # Fail closed on the stored expiry (same bounded ``is_expired`` gate as
        # registration): a corrupt/out-of-range expiry must not leave an auth
        # ceremony challenge live, and a non-numeric value must deny cleanly.
        if is_expired(challenge_row["expires_at"], self._get_timestamp()):
            raise ValueError("Challenge expired")

        challenge = challenge_row["challenge"]

        credential_id_b64 = credential_response.get("id", "")

        cred_row = self._db.fetch_one(
            "SELECT * FROM auth_passkeys WHERE credential_id = ? AND revoked = 0",
            (credential_id_b64,),
        )
        if not cred_row:
            raise ValueError("Unknown credential")

        credential_public_key = cred_row["credential_public_key"]
        current_sign_count = cred_row["sign_count"]

        try:
            verification = verify_authentication_response(
                credential=credential_response,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._config.get("origin", f"https://{self._rp_id}"),
                credential_public_key=credential_public_key,
                credential_current_sign_count=current_sign_count,
            )
        except Exception as e:
            logger.error(f"Passkey authentication verification failed: {e}")
            raise ValueError(f"Authentication verification failed: {e}")

        # Consume the challenge atomically only after successful verification.
        cursor = self._db.execute(
            "UPDATE auth_passkey_challenges SET used = 1 WHERE id = ? AND used = 0",
            (challenge_row["id"],),
        )
        consume_rowcount = getattr(cursor, "rowcount", None)
        # SEC-215: bool is an int subclass.  Without the explicit bool
        # exclusion, a wrapper reporting True (rather than an affected-row
        # count) fails open and authorizes a LOST single-winner claim.
        if (
            not isinstance(consume_rowcount, int)
            or isinstance(consume_rowcount, bool)
            or consume_rowcount < 1
        ):
            raise ValueError("Challenge already used")

        new_sign_count = verification.new_sign_count
        now = self._get_timestamp()

        # SECURITY: advance the sign counter as a compare-and-swap on the exact
        # value this assertion was verified against. The webauthn library only
        # rejects a counter that is not greater than the value we passed in; an
        # unconditional write lets two assertions verified against the same
        # stored counter both commit, and lets a slow request overwrite a newer
        # counter with an older value. Either one reopens the clone/replay
        # window the counter check exists to close. Only an affirmative
        # affected-row count proves this request advanced the counter; anything
        # else fails closed (bool is an int subclass, and None/-1 are not
        # counts). Synced passkeys report a constant counter, so the no-op
        # CAS still matches their row.
        cursor = self._db.execute(
            "UPDATE auth_passkeys SET sign_count = ?, last_used_at = ? "
            "WHERE id = ? AND sign_count = ?",
            (new_sign_count, now, cred_row["id"], current_sign_count),
        )
        sign_count_rowcount = getattr(cursor, "rowcount", None)
        if (
            not isinstance(sign_count_rowcount, int)
            or isinstance(sign_count_rowcount, bool)
            or sign_count_rowcount < 1
        ):
            raise ValueError("Credential counter changed; possible replay")

        user_id = cred_row["user_id"]

        logger.info(f"Passkey authentication successful for user {user_id}")

        return {
            "user_id": user_id,
            "credential_id": credential_id_b64,
            "device_name": cred_row["device_name"],
            "backed_up": bool(cred_row["backed_up"]),
        }

    def list_passkeys(self, user_id: int) -> List[PasskeyCredential]:
        """List all passkeys for a user."""
        if not WEBAUTHN_AVAILABLE:
            return []

        rows = self._db.fetch_all(
            """
            SELECT * FROM auth_passkeys
            WHERE user_id = ? AND revoked = 0
            ORDER BY created_at DESC
            """,
            (user_id,),
        )

        passkeys = []
        for row in rows:
            passkeys.append(
                PasskeyCredential(
                    id=row["id"],
                    user_id=row["user_id"],
                    credential_id=row["credential_id"],
                    credential_public_key=row["credential_public_key"],
                    sign_count=row["sign_count"],
                    device_type=row["device_type"],
                    device_name=row["device_name"],
                    aaguid=row["aaguid"],
                    transports=row["transports"].split(",")
                    if row["transports"]
                    else [],
                    backed_up=bool(row["backed_up"]),
                    created_at=row["created_at"],
                    last_used_at=row["last_used_at"],
                    revoked=bool(row["revoked"]),
                )
            )

        return passkeys

    def revoke_passkey(self, user_id: int, passkey_id: int) -> bool:
        """Revoke a passkey."""
        if not WEBAUTHN_AVAILABLE:
            return False

        cursor = self._db.execute(
            "UPDATE auth_passkeys SET revoked = 1 WHERE id = ? AND user_id = ? AND revoked = 0",
            (passkey_id, user_id),
        )
        # Only an affirmative affected-row count proves the credential was
        # actually revoked. A DB-API driver may report ``None`` or ``-1`` when
        # it cannot determine the count, and ``bool`` is an ``int`` subclass,
        # so a wrapper reporting ``True`` is not a row count either:
        # ``None == 0``, ``-1 == 0`` and ``True == 0`` are all False and used
        # to fall through as success. That told the caller a lost/stolen key
        # was removed -- and let the manager revoke every session and clear
        # ``passkey_enabled`` -- while the credential row could still be live.
        revoke_rowcount = getattr(cursor, "rowcount", None)
        if (
            not isinstance(revoke_rowcount, int)
            or isinstance(revoke_rowcount, bool)
            or revoke_rowcount < 1
        ):
            return False

        remaining = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM auth_passkeys WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )

        if remaining and remaining["count"] == 0:
            self._db.execute(
                "UPDATE auth_users SET passkey_enabled = 0 WHERE id = ?",
                (user_id,),
            )

        logger.info(f"Passkey {passkey_id} revoked for user {user_id}")
        return True

    def rename_passkey(self, user_id: int, passkey_id: int, new_name: str) -> bool:
        """Rename a passkey."""
        if not WEBAUTHN_AVAILABLE:
            return False

        cursor = self._db.execute(
            "UPDATE auth_passkeys SET device_name = ? WHERE id = ? AND user_id = ? AND revoked = 0",
            (new_name, passkey_id, user_id),
        )

        return getattr(cursor, "rowcount", 0) > 0

    def cleanup_expired_challenges(self) -> int:
        """Clean up expired challenges."""
        now = self._get_timestamp()
        result = self._db.execute(
            "DELETE FROM auth_passkey_challenges WHERE expires_at < ?",
            (now,),
        )
        count = getattr(result, "rowcount", 0)
        if count > 0:
            logger.debug(f"Cleaned up {count} expired passkey challenges")
        return count


__all__ = [
    "PasskeyManager",
    "PasskeyCredential",
    "RegistrationOptions",
    "AuthenticationOptions",
    "generate_passkey_registration_options",
    "verify_passkey_registration",
    "generate_passkey_authentication_options",
    "verify_passkey_authentication",
    "list_passkeys",
    "revoke_passkey",
    "rename_passkey",
]
