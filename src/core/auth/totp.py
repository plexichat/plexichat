"""
TOTP (Time-based One-Time Password) implementation for 2FA.

Compatible with Google Authenticator, Authy, and other TOTP apps.
Includes replay attack prevention and DoS mitigation for backup codes.
"""

import os
import re
import time
import hashlib
import hmac
import threading
import importlib
from typing import List, Tuple, Optional, Dict, Any, Union

try:
    qrcode = importlib.import_module("qrcode")
except Exception:
    qrcode = None
    import logging as _logging

    _logging.getLogger(__name__).info(
        "qrcode module not available — QR code generation will be disabled"
    )

import utils.config as config

from src.core.bounded_lru import BoundedLRU

# Import encryption for storing secrets
from src.utils.encryption import (
    encrypt_data,
    decrypt_data,
)

# pyotp for TOTP
import pyotp
import utils.logger as logger


# Authenticators emit plain ASCII decimal digits. ``str.isdigit()`` also accepts
# Unicode decimal digits (fullwidth "５", Arabic-Indic "٥", ...), and pyotp's
# verifier accepts some of those spellings as the same numeric code. That is a
# replay bypass: the replay-cache key is built from the raw code text, so a code
# claimed as "123456" and the very same code submitted as "１２３４５６" land in
# different buckets and the second is accepted. Pin the grammar to ASCII digits
# so every spelling that can verify shares one canonical replay key, and reject
# non-canonical input fail-closed at this trust boundary.
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")


# Replay-claim keys join four caller-influenced values with ``:`` (user,
# code, purpose, actor). A value carrying the delimiter can forge the key of
# a different argument tuple: e.g. ("1:2", "3", None, "1") and
# (1, "2:3", None, None) both produced ``1:2:3:p:default:a:1``. That lets one
# caller suppress or bypass another caller's single-use claim. Render every
# value as exactly one bounded, delimiter-free, glob-inert segment. Decimal
# ids and the ordinary ASCII code/purpose text pass through unchanged, so
# existing claim keys keep their legacy shape and TTL behaviour.
_MAX_REPLAY_KEY_SEGMENT_LEN = 128


def _replay_key_segment(value: object) -> str:
    """Encode ``value`` as a single bounded, delimiter-free key segment."""
    text = str(value)
    out = []
    for ch in text:
        code = ord(ch)
        if ch in "%:*?[]\x00" or code < 0x20 or code == 0x7F:
            out.append(f"%{code:02X}")
        else:
            out.append(ch)
    encoded = "".join(out)
    if len(encoded) > _MAX_REPLAY_KEY_SEGMENT_LEN:
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
        encoded = encoded[: _MAX_REPLAY_KEY_SEGMENT_LEN - 13] + "~" + digest
    return encoded


def _replay_cache_key(user_id, code, purpose, acting_user_id) -> str:
    """Build one unambiguous replay-claim key from its four components."""
    actor = acting_user_id if acting_user_id is not None else user_id
    purpose_text = purpose if purpose else "default"
    return (
        f"{_replay_key_segment(user_id)}:{_replay_key_segment(code)}"
        f":p:{_replay_key_segment(purpose_text)}"
        f":a:{_replay_key_segment(actor)}"
    )


class TOTPReplayCache:
    """
    Thread-safe cache to prevent TOTP code replay attacks.

    Tracks used codes within their validity window to prevent reuse.
    """

    def __init__(self, ttl_seconds: int = 90):
        """
        Initialize replay cache.

        Args:
            ttl_seconds: How long to remember used codes (should be >= TOTP interval + window)
        """
        self._used_codes: Dict[str, int] = {}  # key -> expiry_timestamp
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._last_cleanup = 0
        # Shared-database claim store (set via set_db). Used when no Valkey
        # backend is configured so replay protection still holds across
        # workers on the same database.
        self._db: Optional[Any] = None
        self._db_table_ready = False
        self._db_lock = threading.Lock()
        self._last_db_cleanup = 0

    def set_db(self, db: Any) -> None:
        """Attach the shared database used for cross-worker replay claims."""
        self._db = db
        self._db_table_ready = False

    def _ensure_db_table(self) -> bool:
        """Create the claim table on first use. Returns False when unusable."""
        db = self._db
        if db is None:
            return False
        if self._db_table_ready:
            return True
        with self._db_lock:
            if self._db_table_ready:
                return True
            try:
                from .schema import ensure_totp_replay_table

                ensure_totp_replay_table(db)
                self._db_table_ready = True
                return True
            except Exception as e:
                logger.warning(
                    f"TOTP replay cache: could not prepare the shared claim table: {e}"
                )
                return False

    def _db_cleanup(self, now_ms: int) -> None:
        """Best-effort purge of expired claims (rate-limited to once per 5min)."""
        if now_ms - self._last_db_cleanup < 300_000:
            return
        self._last_db_cleanup = now_ms
        db = self._db
        if db is None:
            return
        try:
            db.execute("DELETE FROM auth_totp_replay WHERE expires_at <= ?", (now_ms,))
        except Exception as exc:
            # Expired replay rows are also filtered by ``expires_at`` on read, so
            # a failed prune only costs space.
            logger.debug(f"totp replay prune failed: {exc}")

    def _db_cache_claim(self, key: str, ttl_seconds: int) -> Optional[bool]:
        """Claim ``key`` in the shared database.

        Returns:
            True  - claim succeeded (code not seen before in any worker).
            False - replay detected (a live claim already exists).
            None  - no usable database; caller must fall back to the
                    process-local cache.

        ``insert_or_ignore`` is an atomic primary-key claim on both SQLite
        and PostgreSQL, so exactly one worker wins even under concurrency.
        """
        db = self._db
        if db is None or not self._ensure_db_table():
            return None
        # Millisecond resolution: second-resolution expiry made the claim live
        # anywhere from 0 to ttl seconds, so a claim made just before a second
        # boundary was already expired for the replay that followed it. The
        # column is INTEGER and holds milliseconds (see auth/schema.py).
        now_ms = int(time.time() * 1000)
        expires = now_ms + int(ttl_seconds * 1000)
        try:
            # Free an expired leftover first so a stale row cannot block a
            # legitimate new window; the conditional delete is atomic and the
            # subsequent insert is the actual single-winner claim.
            db.execute(
                "DELETE FROM auth_totp_replay WHERE claim_key = ? AND expires_at <= ?",
                (key, now_ms),
            )
            claimed = db.insert_or_ignore(
                "auth_totp_replay", ["claim_key", "expires_at"], (key, expires)
            )
            self._db_cleanup(now_ms)
            return bool(claimed)
        except Exception as e:
            logger.warning(f"TOTP replay cache: shared database fallback failed: {e}")
            return None

    @staticmethod
    def _shared_cache_claim(key: str, ttl_seconds: int) -> Optional[bool]:
        """Try to claim ``key`` once in the shared (Valkey) cache.

        Returns:
            True  - claim succeeded (code not seen before, now marked used).
            False - replay detected (key already claimed).
            None  - no shared backend configured or the backend errored;
                    caller must fall back to the process-local cache.
        """
        try:
            from src.core.database.valkey_client import (
                get_client,
                is_available,
                ValkeyOperationError,
            )
        except Exception:  # pragma: no cover - defensive
            return None

        client = get_client()
        if not client or not is_available():
            return None
        full_key = f"totp_replay:{key}"
        try:
            # SET NX + EXPIRE is an atomic claim-and-mark: exactly one worker
            # wins, every other worker sees the replay. A plain SET would
            # overwrite the previous claim and accept the replay, so the
            # conditional variant is load-bearing here.
            set_nx = getattr(client, "set_nx", None)
            if not callable(set_nx):  # pragma: no cover - back-compat
                # Without a conditional SET there is no atomic claim; fall
                # through to the shared-database claim instead of
                # overwriting with a plain SET (which would accept replays).
                return None
            claimed = set_nx(full_key, "1", ttl_seconds)
            return bool(claimed)
        except ValkeyOperationError:
            logger.warning(
                "TOTP replay cache: shared backend error - falling back to "
                "process-local replay window"
            )
            return None
        except Exception as e:  # pragma: no cover - defensive
            logger.warning(f"TOTP replay cache: unexpected shared-cache error: {e}")
            return None

    def _cleanup(self, now: int) -> None:
        """Remove expired entries. Called while holding lock."""
        # Cleanup if 30 seconds passed OR if cache is getting large
        if now - self._last_cleanup < 30 and len(self._used_codes) < 1000:
            return
        self._last_cleanup = now
        expired = [k for k, v in self._used_codes.items() if v < now]
        for k in expired:
            del self._used_codes[k]

    def check_and_mark(
        self,
        user_id: Union[int, str],
        code: str,
        purpose: Optional[str] = None,
        acting_user_id: Optional[Union[int, str]] = None,
        ttl_seconds: Optional[int] = None,
    ) -> bool:
        """
        Check if code was already used and mark it as used.

        Security: the cache key includes both the user being authenticated
        and the actor presenting the code (so an admin presenting a 2FA
        code during impersonation cannot reuse a code that was meant for a
        different operation) and the declared purpose of the verification.

        Args:
            user_id: User ID the code is intended for
            code: The TOTP code
            purpose: Optional logical scope (e.g. "login", "set_2fa", "withdraw")
            acting_user_id: Optional ID of the principal presenting the code
            ttl_seconds: Optional minimum lifetime for this claim. The cache's
                own TTL is a floor; a larger value may be supplied by callers
                whose validity window is longer than the cache default (see
                ``verify_totp_code``). Never shortens a claim.
        """
        # Fail closed: an explicit TTL is a *minimum* lifetime, not a way to
        # shrink a claim below the cache's configured floor.
        ttl = self._ttl if ttl_seconds is None else max(self._ttl, int(ttl_seconds))

        key = _replay_cache_key(user_id, code, purpose, acting_user_id)
        now = int(time.time())

        # Claim in BOTH shared stores whenever they are reachable, not just the
        # first one. They can disagree when only one is reachable from a given
        # worker (Valkey outage/failover, or a DB hiccup): a code claimed in
        # Valkey alone is invisible to a worker that fell back to the database,
        # and vice versa, so each would accept the replay. Either store
        # reporting a replay rejects; a win in one is mirrored into the other.
        shared = self._shared_cache_claim(key, ttl)
        if shared is False:
            return False
        db_claim = self._db_cache_claim(key, ttl)
        if db_claim is False:
            return False
        if shared is True or db_claim is True:
            return True

        with self._lock:
            self._cleanup(now)

            if key in self._used_codes:
                return False  # Replay detected

            self._used_codes[key] = now + ttl
            return True


# Global replay cache instance
_replay_cache = TOTPReplayCache(ttl_seconds=90)


def set_replay_cache_db(db: Any) -> None:
    """Attach a shared database to the global replay cache.

    Called from the auth manager at setup so TOTP replay protection spans
    all workers even when no shared cache backend is configured.
    """
    _replay_cache.set_db(db)


def get_totp_config() -> Dict[str, Any]:
    """Get TOTP configuration from config system."""
    defaults = {
        "enabled": True,
        "issuer": "Plexichat",
        "digits": 6,
        "interval": 30,
        "backup_code_count": 10,
        "backup_code_length": 8,
        "backup_code_max_checks": 3,  # DoS mitigation
    }

    auth_config = config.get("authentication", {})
    user_totp_config = auth_config.get("totp", {})

    # Merge user config into defaults
    return {**defaults, **user_totp_config}


def generate_totp_secret() -> str:
    """
    Generate a new TOTP secret.

    Returns:
        Base32-encoded secret string
    """
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str) -> str:
    """
    Encrypt a TOTP secret for database storage.

    Args:
        secret: Plain TOTP secret

    Returns:
        Encrypted secret string
    """
    return encrypt_data(secret)


# Every 2FA verification (challenge completion, confirm, disable) re-reads the
# same ciphertext from ``auth_users.totp_secret_encrypted`` and decrypts it
# again. ``decrypt_data`` looks its AES key up through the keyring's file lock
# on every call (~40us here), so repeating the identical decryption for the
# same account is pure overhead on a credential-check hot path.
#
# The cache below memoises only that decryption, keyed by the *non-secret*
# user id. Security is preserved by binding each cached plaintext to a digest
# of the exact ciphertext it came from, so a rotated/disabled secret never
# reuses a stale plaintext (self-invalidating), and by failing closed: a
# decryption error is never cached and propagates to the caller. The value is
# process-local, entry/byte/TTL bounded via BoundedLRU, and the plaintext is
# already held in this same process for the duration of every verification, so
# a short-lived bounded entry does not widen the secret's exposure surface.
_TOTP_SECRET_CACHE = BoundedLRU(
    max_entries=1024,
    max_bytes=256 * 1024,
    ttl_seconds=60.0,
)


def _totp_secret_fingerprint(encrypted_secret: str) -> bytes:
    """One-way fingerprint of the ciphertext, used to bind cache entries."""
    return hashlib.sha256(encrypted_secret.encode("utf-8")).digest()


def decrypt_totp_secret(
    encrypted_secret: str,
    user_id: Optional[Union[int, str]] = None,
) -> str:
    """Decrypt a TOTP secret, memoised per non-secret user id.

    A cached plaintext is served only when its ciphertext fingerprint still
    matches ``encrypted_secret``; otherwise the secret is decrypted again from
    the authoritative ciphertext. Decryption failures are never cached and
    propagate to the caller (fail closed). Omitting ``user_id`` keeps the
    legacy uncached path for callers without an account identity.
    """
    if user_id is None:
        return decrypt_data(encrypted_secret)

    fingerprint = _totp_secret_fingerprint(encrypted_secret)
    cached = _TOTP_SECRET_CACHE.get(user_id)
    # ``cached[0]`` and ``fingerprint`` are both 32-byte SHA-256 digests.
    # Route the binding check through the same constant-time choke point as
    # ``verify_backup_code`` below: a plain ``==`` short-circuits on the first
    # differing byte and leaks a prefix oracle on the 2FA verification path.
    if cached is not None and hmac.compare_digest(cached[0], fingerprint):
        return cached[1]

    secret = decrypt_data(encrypted_secret)
    _TOTP_SECRET_CACHE.set(user_id, (fingerprint, secret))
    return secret


def clear_totp_secret_cache() -> None:
    """Drop every cached decrypted secret (tests / explicit invalidation)."""
    _TOTP_SECRET_CACHE.clear()


def generate_totp_uri(secret: str, username: str, issuer: Optional[str] = None) -> str:
    """
    Generate a TOTP provisioning URI for QR codes.

    Args:
        secret: TOTP secret
        username: User's username or email
        issuer: App name (defaults to config)

    Returns:
        otpauth:// URI string
    """
    totp_config = get_totp_config()
    if issuer is None:
        issuer = totp_config.get("issuer", "Plexichat")

    totp = pyotp.TOTP(
        secret,
        digits=totp_config.get("digits", 6),
        interval=totp_config.get("interval", 30),
    )

    return totp.provisioning_uri(name=username, issuer_name=issuer)


def _claim_totp_window(
    user_id: Union[int, str],
    purpose: Optional[str],
    acting_user_id: Optional[Union[int, str]],
    interval: int,
    window: int,
    ttl_seconds: Optional[int] = None,
) -> bool:
    """Atomically claim *every* code that is valid at this instant.

    ``pyotp``'s ``valid_window=N`` accepts the codes of ``2*N+1`` adjacent
    time steps. A replay key on the presented code alone leaves all the other
    accepted codes live, so two different still-valid codes could each
    authorize a separate step-up (two logins, a login and a 2FA disable, ...)
    inside one validity window. Claiming the whole accepted step range closes
    that gap: any other code valid right now must claim one of these keys, and
    the claim is single-winner (SET NX / insert-or-ignore / bounded guard), so
    at most one caller can own the window.

    The markers are non-numeric and cannot collide with a real TOTP code, and
    are scoped by ``(user, purpose, actor)`` exactly like the code claim, so
    purpose isolation is preserved. A failed claim is fail-closed: the caller
    must not accept a code it could not exclusively claim a window for.
    """
    step = int(time.time()) // max(1, interval)
    for marker_step in range(step - window, step + window + 1):
        if not _replay_cache.check_and_mark(
            user_id,
            f"#win:{marker_step}",
            purpose=purpose,
            acting_user_id=acting_user_id,
            ttl_seconds=ttl_seconds,
        ):
            return False
    return True


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    user_id: Optional[Union[int, str]] = None,
    purpose: Optional[str] = None,
    acting_user_id: Optional[Union[int, str]] = None,
) -> bool:
    """
    Verify a TOTP code with replay attack prevention.

    The replay cache is now keyed by ``(user_id, code, purpose, acting_user_id)``
    so a code presented for one purpose cannot be replayed against another
    (e.g. a ``login``-purpose code cannot be used to authorize a 2FA
    disable).  Callers MUST supply ``purpose`` and ``acting_user_id`` for
    any privileged operation; the legacy single-user ``user_id`` form is
    preserved for back-compat but is no longer the default.

    Args:
        secret: TOTP secret
        code: 6-digit code from authenticator app
        window: Number of time windows to check (for clock drift)
        user_id: User ID for replay prevention (if None, replay check is skipped)
        purpose: Logical scope of this code use (e.g. "login", "disable_2fa")
        acting_user_id: ID of the principal presenting the code

    Returns:
        True if code is valid and not a replay
    """
    # ASCII-only gate, NOT ``str.isdigit()``: the latter accepts Unicode digit
    # homoglyphs that pyotp may still verify, which would claim a fresh replay
    # key and let an already-used one-time code through a second time.
    if not isinstance(code, str) or not _ASCII_DIGITS_RE.fullmatch(code):
        return False

    totp_config = get_totp_config()

    try:
        interval = int(totp_config.get("interval", 30))
    except (TypeError, ValueError):
        interval = 30
    interval = max(1, interval)

    # SECURITY: a code is cryptographically valid for ``2*window+1`` steps,
    # i.e. ``(2*window+1) * interval`` seconds. The replay claim must live at
    # least that long, otherwise raising ``interval`` above the cache's 30s
    # default leaves the code valid after its claim expired and lets the same
    # code be replayed inside its validity window. Fail closed by rounding up.
    claim_ttl = max(1, 2 * int(window) + 1) * interval

    totp = pyotp.TOTP(
        secret,
        digits=totp_config.get("digits", 6),
        interval=interval,
    )

    # First verify the code is cryptographically valid
    if not totp.verify(code, valid_window=window):
        return False

    # Then check for replay attack (if user_id provided)
    if user_id is not None:
        if not _replay_cache.check_and_mark(
            user_id,
            code,
            purpose=purpose,
            acting_user_id=acting_user_id,
            ttl_seconds=claim_ttl,
        ):
            return False  # Replay detected
        # The code is single-use, but valid_window admits 2*window+1 adjacent
        # codes. Consume the whole window atomically so a *different* code that
        # is still valid cannot be presented for a second step-up. Fail closed
        # if any of the window's single-winner claims cannot be made.
        if not _claim_totp_window(
            user_id,
            purpose,
            acting_user_id,
            interval,
            window,
            ttl_seconds=claim_ttl,
        ):
            return False

    return True


def generate_backup_codes(count: Optional[int] = None) -> List[str]:
    """
    Generate backup codes for 2FA recovery.

    Args:
        count: Number of codes to generate (defaults to config)

    Returns:
        List of backup codes in XXXX-XXXX format
    """
    totp_config = get_totp_config()
    if count is None:
        count = int(totp_config.get("backup_code_count", 10))

    code_length = int(totp_config.get("backup_code_length", 8))
    # F3: enforce minimum entropy floor — 8 hex chars (32 bits) minimum;
    # lower values are clamped and warned so misconfiguration cannot weaken
    # backup codes below ~10/2^32 guessing resistance.
    if code_length < 8:
        import logging as _logging

        _logging.getLogger(__name__).warning(
            "backup_code_length %s below minimum 8 — clamping to 8", code_length
        )
        code_length = 8
    # Ensure even length for symmetric dash formatting and notify completeness
    if code_length % 2 != 0:
        code_length += 1
    half_length = code_length // 2

    codes = []
    seen_codes = set()
    attempts = 0
    # Backup codes are single-use credentials: a duplicated code hashes to
    # two identical stored digests, and consuming the matched slot alone
    # would leave the second copy redeemable, quietly making one code
    # usable twice. Mint distinct codes only. The attempt bound fails
    # closed (raise) instead of looping forever on a broken RNG or an
    # unrepresentable count/length configuration.
    while len(codes) < count:
        attempts += 1
        if attempts > max(1000, count * 100):
            raise ValueError(
                "could not generate the requested number of distinct backup codes"
            )
        # Generate random bytes and convert to hex
        random_bytes = os.urandom(half_length)
        code = random_bytes.hex().upper()
        # Format as XXXX-XXXX (length notification: each code is code_length chars plus dash)
        formatted = f"{code[:half_length]}-{code[half_length:]}"
        if formatted in seen_codes:
            continue
        seen_codes.add(formatted)
        codes.append(formatted)

    return codes


def _hash_backup_code(code: str) -> str:
    """Fast hash a single backup code using SHA-256.

    Backup codes are high-entropy random tokens, so Argon2id is unnecessary
    overhead. SHA-256 provides adequate protection for storage.
    """
    normalized = code.replace("-", "").lower()
    return hashlib.sha256(normalized.encode()).hexdigest()


def hash_backup_codes(codes: List[str]) -> List[str]:
    """Hash backup codes for storage.

    Uses SHA-256 — backup codes are high-entropy random tokens, so
    expensive Argon2id hashing provides no meaningful security benefit.
    """
    return [_hash_backup_code(c) for c in codes]


def verify_backup_code(
    code: str, hashed_codes: List[Any], max_checks: Optional[int] = None
) -> Tuple[bool, int]:
    """Verify a backup code against stored hashes.

    Args:
        code: Backup code to verify (with or without dash)
        hashed_codes: List of hashed backup codes
        max_checks: Deprecated and ignored; all stored backup codes are checked

    Returns:
        Tuple of (valid, index) where index is the matched code index or -1
    """
    normalized = code.replace("-", "").lower()
    candidate = hashlib.sha256(normalized.encode()).hexdigest()

    for i, entry in enumerate(hashed_codes):
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            _, hashed = entry
        else:
            hashed = entry

        hashed_str = str(hashed) if not isinstance(hashed, str) else hashed

        if hmac.compare_digest(candidate, hashed_str):
            return True, i

    return False, -1


def generate_qr_code_data(uri: str) -> bytes:
    """
    Generate QR code image data for a TOTP URI.

    Args:
        uri: TOTP provisioning URI

    Returns:
        PNG image data as bytes
    """
    from io import BytesIO

    if qrcode is None:
        raise RuntimeError("qrcode is required to generate QR codes")

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")

    buffer = BytesIO()
    img.save(buffer, "PNG")
    return buffer.getvalue()


def get_current_totp_code(secret: str) -> str:
    """
    Get the current TOTP code for a secret.
    Useful for testing.

    Args:
        secret: TOTP secret

    Returns:
        Current 6-digit code
    """
    totp_config = get_totp_config()

    totp = pyotp.TOTP(
        secret,
        digits=totp_config.get("digits", 6),
        interval=totp_config.get("interval", 30),
    )

    return totp.now()
