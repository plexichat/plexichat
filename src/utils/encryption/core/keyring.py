"""
Keyring manager - Manages encryption keys at rest.

Supports multiple key versions for rotation, encrypted storage using AES-GCM,
and KEK (Key Encryption Key) via environment variables or HSM/TPM vault.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import utils.logger as logger

from .file_lock import acquire_file_lock, release_file_lock


class KeyringDecryptionError(RuntimeError):
    """Raised when a keyring file cannot be decrypted (KEK mismatch or corruption)."""

    pass


class KeyringMigrationError(KeyringDecryptionError):
    """Raised when a fallback-loaded keyring cannot be safely migrated to its
    dedicated KEK (e.g. the dedicated KEK is unavailable or mismatched)."""

    pass


# Pepper ids double as password-hash envelope labels; keep the charset tight
# (must match the envelope regex in `src.utils.encryption.pepper`).
_PEPPER_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")

# ``acquire_file_lock`` is non-blocking by contract, so a caller that needs
# mutual exclusion has to retry. Writes are short, so a 30s contention timeout
# only fires when a peer process is wedged mid-write (a hung writer, not a busy
# one), and failing loudly beats writing without the lock.
_LOCK_TIMEOUT_SECONDS = 30.0
_LOCK_RETRY_SECONDS = 0.02

# A KEK change must NEVER invalidate the whole shared Valkey keyspace. Every
# worker uses the same prefixed keyspace, so a bare ``*`` pattern SCANs
# and DELs the coordination state of the entire fleet: Snowflake node-id leases
# (``snowflake:node-lease:*``), distributed locks (``lock:*``), rate-limit
# buckets (``ratelimit:*``), OTP replay claims (``admin_otp_claim:*``) and
# gateway/presence leases. Losing those mid-rotation lets two workers claim the
# same snowflake id, breaks mutual exclusion and drops live credentials. Only
# read-cache namespaces that can hold decrypted key material are dropped; this
# tuple is fixed and small, so no caller can widen the scope at runtime.
_KEK_CACHE_INVALIDATION_PREFIXES = (
    "cache:",
    "token_verify:",
    "user_data:",
    "user_by_username:",
    "user_profile:",
    "current_user_api:",
)


# A KEK prefix is a literal namespace segment spliced into a shared Valkey
# SCAN pattern. Bound its length and refuse glob metacharacters so a crafted
# or misconfigured prefix cannot widen the keyspace or mint unbounded distinct
# keys on every worker. ``prefix`` already ends in ``:``, so the pattern is
# anchored to a complete literal namespace segment (no neighbour over-match).
_MAX_KEK_CACHE_PREFIX_CHARS = 64
_KEK_GLOB_METACHARS = frozenset("*?[]\\")


def _kek_cache_prefix_pattern(prefix: str) -> str:
    """Return a bounded, glob-safe, namespace-anchored KEK SCAN pattern."""
    if not isinstance(prefix, str) or not prefix:
        raise ValueError("KEK cache prefix must be a non-empty string")
    if len(prefix) > _MAX_KEK_CACHE_PREFIX_CHARS:
        raise ValueError(f"KEK cache prefix too long: {prefix!r}")
    if any(ch in prefix for ch in _KEK_GLOB_METACHARS):
        raise ValueError(f"KEK cache prefix carries glob metacharacters: {prefix!r}")
    if not prefix.endswith(":"):
        raise ValueError(f"KEK cache prefix is not namespace-anchored: {prefix!r}")
    return f"{prefix}*"


def _invalidate_kek_bound_cache() -> int:
    """Drop KEK-sensitive cache keys only, never the shared keyspace.

    Returns the total number of entries invalidated. Cache invalidation is
    best effort here: the decryption failure itself is the fail-closed
    decision, so a partial failure still returns what was cleared.
    """
    from src.core.database import invalidate_pattern

    total = 0
    for prefix in _KEK_CACHE_INVALIDATION_PREFIXES:
        total += int(invalidate_pattern(_kek_cache_prefix_pattern(prefix)) or 0)
    return total


class Keyring:
    """
    Manages multiple versions of encryption keys for rotation support.
    Keys are encrypted at rest using a Key Encryption Key (KEK).

    Thread-safe within a process and uses file locking for multi-process safety.

    Each keyring can have its own dedicated KEK for enhanced security:
    - system_keyring.json: PLEXICHAT_SYSTEM_KEY (or fallback)
    - message_keyring.json: PLEXICHAT_MESSAGE_KEY (or fallback)
    - file_keyring.json: PLEXICHAT_MEDIA_KEY (or fallback)
    """

    def __init__(
        self,
        keyring_path: Path,
        kek_env_var: Optional[str] = None,
        fallback_to_system: bool = True,
    ):
        self.path = keyring_path
        self.kek_env_var = kek_env_var or self._default_kek_env_var(keyring_path)
        self.fallback_to_system = fallback_to_system
        self.lock_path = keyring_path.with_suffix(".lock")
        self.current_version: int = 0
        self.current_key_source: str = "unknown"
        self.keys: Dict[int, bytes] = {}
        self.blind_index_root_key: Optional[bytes] = None
        # Versioned password-pepper secrets (pepper_id -> 32 bytes). Stored
        # alongside the data keys so they are encrypted at rest by this
        # keyring's KEK; generated once via CSRNG and never derived.
        self.pepper_keys: Dict[str, bytes] = {}
        self.rotated_at: int = 0
        self._thread_lock = threading.Lock()
        # True when the on-disk keyring was decrypted with the fallback
        # (PLEXICHAT_SYSTEM_KEY) path rather than this keyring's dedicated KEK.
        # Forward migration rewraps the file under the dedicated KEK as soon as
        # it is available so the fallback window is explicit and bounded.
        self._loaded_via_fallback: bool = False
        # Set when a fallback-loaded keyring cannot be safely rewrapped under
        # its dedicated KEK. Reads remain possible (data recovered in memory)
        # but writes are refused to avoid persisting under an unsafe/ambiguous
        # state. Cleared on successful migration.
        self._migration_blocked_reason: Optional[str] = None
        self.load()

        # Initialize blind index root key if it doesn't exist
        if not self.blind_index_root_key and self.keys:
            self.blind_index_root_key = self._derive_blind_index_root_key()
            self.save()

    def _derive_blind_index_root_key(self) -> bytes:
        """Deterministically derive the blind-index root key from the KEK.

        Derived (rather than randomly generated) so that every
        :class:`EncryptionManager` instance in the process computes the
        same blind index regardless of *when* its keyring was loaded. The
        previous ``secrets.token_bytes(32)`` generation produced a new key
        each time a keyring was loaded after keys already existed, so a
        long-lived module singleton (created before any keys) disagreed
        with later-created managers and lookups silently failed.
        """
        kek = self._get_kek(fallback=False)
        return hashlib.blake2b(
            kek, key=b"plexichat:blind-index-root:v1", digest_size=32
        ).digest()

    def get_blind_index_root_key(self) -> bytes:
        """Return the blind-index root key, deriving and persisting it lazily.

        Derived deterministically from the KEK so every manager instance
        agrees, and persisted so it also survives KEK rotation (a manager
        created later loads the persisted value instead of re-deriving).
        """
        if self.blind_index_root_key is None:
            self.blind_index_root_key = self._derive_blind_index_root_key()
            self.save()
        return self.blind_index_root_key

    @staticmethod
    def _default_kek_env_var(keyring_path: Path) -> str:
        """Select the production KEK for known keyring filenames."""
        keyring_name = keyring_path.name
        if keyring_name == "message_keyring.json":
            return "PLEXICHAT_MESSAGE_KEY"
        if keyring_name == "file_keyring.json":
            return "PLEXICHAT_MEDIA_KEY"
        return "PLEXICHAT_SYSTEM_KEY"

    def _detect_current_key_source(self, stored_source: Optional[str] = None) -> str:
        """Infer where the current key came from.

        SECURITY: the previous implementation returned the literal
        string ``"generated"`` from every branch, which made
        startup-time KEK-source warnings (e.g. "we are running on a
        machine-local fallback key") completely broken. We now introspect
        the live vault and KEK-resolution order to report a truthful
        source label.
        """
        if stored_source and stored_source in {"env", "hsm", "tpm", "local"}:
            return stored_source

        # Walk the real KEK resolution order so we know which backing
        # store the live key actually came from.
        try:
            from ..vault import HardwareVault

            # Try the dedicated KEK first; fall back to the system KEK so
            # operators running the off-spec shared key path still see the
            # correct label.
            for env in (self.kek_env_var, "PLEXICHAT_SYSTEM_KEY"):
                try:
                    probe = HardwareVault(kek_env_var=env)
                    src = probe.get_source()
                    if src in {"env", "hsm", "tpm", "local"}:
                        return src
                except Exception as exc:
                    logger.debug(f"vault source probe failed: {exc}")
                    continue
        except Exception as exc:
            logger.debug(f"vault probe unusable, falling back to metadata: {exc}")

        # If we cannot probe the vault, only fall back to the persisted
        # metadata value if it is one of the legitimate labels.  Any
        # other stored label (e.g. ``generated``) is treated as
        # ``unknown`` rather than mis-reported as secure.
        if stored_source == "generated":
            return "generated"

        return "unknown"

    def _get_kek(self, fallback: bool = False) -> bytes:
        """
        Get the Key Encryption Key (KEK) for this keyring.

        Args:
            fallback: If True, try PLEXICHAT_SYSTEM_KEY as fallback

        Returns:
            The KEK bytes
        """
        from ..vault import HardwareVault

        # A fallback request means the caller has already tried (and failed to
        # decrypt with) this keyring's dedicated KEK. Retrying that same KEK
        # here would return the wrong key and turn the recovery read into a
        # second InvalidTag; go straight to the system KEK instead.
        if not fallback:
            try:
                vault_instance = HardwareVault(kek_env_var=self.kek_env_var)
                kek = vault_instance.get_kek()
                if kek:
                    return kek
            except Exception as e:
                raise KeyringDecryptionError(
                    f"Failed to get KEK from {self.kek_env_var}: {e}"
                )

        # Fallback to system KEK if enabled
        if fallback and self.kek_env_var != "PLEXICHAT_SYSTEM_KEY":
            try:
                vault_instance = HardwareVault(kek_env_var="PLEXICHAT_SYSTEM_KEY")
                kek = vault_instance.get_kek()
                if kek:
                    logger.info(
                        f"Using fallback KEK from PLEXICHAT_SYSTEM_KEY for {self.path.name}"
                    )
                    return kek
            except Exception as e:
                logger.error(f"Fallback KEK retrieval failed: {e}")

        raise KeyringDecryptionError(
            f"Unable to retrieve KEK for keyring {self.path.name}. "
            f"Ensure {self.kek_env_var} is set or configure HSM/TPM."
        )

    def _with_file_lock(self, func, *args, **kwargs):
        """Execute function with both thread and file lock.

        The lock file is opened in BINARY append mode ("ab") rather than
        text-write mode ("w"):
        - Binary mode is required by ``msvcrt.locking`` on Windows, which
          operates on raw bytes - text-mode translation can shift the
          byte offsets silently and cause the lock to miss the byte range.
        - Append mode avoids truncation. Truncating the existing lock
          file between acquire/release races with other processes that
          may have already opened the file via its previous inode.
        """
        with self._thread_lock:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.lock_path, "ab") as lock_file:
                # ``acquire_file_lock`` reports contention rather than waiting
                # for it, and the return value used to be ignored: a second
                # process (an xdist worker, or two server processes) proceeded
                # without the lock and both wrote the same temporary file, so
                # one of them lost it between ``open`` and ``os.replace`` and
                # raised FileNotFoundError. Wait for the lock instead.
                deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
                while not acquire_file_lock(lock_file, exclusive=True):
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"timed out after {_LOCK_TIMEOUT_SECONDS:g}s waiting for "
                            f"the keyring lock {self.lock_path}"
                        )
                    time.sleep(_LOCK_RETRY_SECONDS)
                try:
                    return func(*args, **kwargs)
                finally:
                    release_file_lock(lock_file)

    def load(self):
        """Load encrypted keyring from disk with KEK fallback."""
        self._with_file_lock(self._load_from_disk)

    def _load_from_disk(self):
        """Decrypt and parse the keyring file (caller must hold the lock)."""
        self._loaded_via_fallback = False
        self._migration_blocked_reason = None
        if not self.path.exists():
            return

        try:
            with open(self.path, "r") as f:
                encrypted_data = json.load(f)

            # Decrypt the keyring payload
            payload = base64.b64decode(encrypted_data["payload"])
            nonce = base64.b64decode(encrypted_data["nonce"])

            # Try dedicated KEK first, then the system KEK for old keyrings
            loaded_via_fallback = False
            try:
                kek = self._get_kek(fallback=False)
                decrypted = AESGCM(kek).decrypt(nonce, payload, None)
            except Exception:
                if not (
                    self.fallback_to_system
                    and self.kek_env_var != "PLEXICHAT_SYSTEM_KEY"
                ):
                    raise
                logger.warning(
                    f"Failed to decrypt {self.path.name} with {self.kek_env_var}, "
                    "trying PLEXICHAT_SYSTEM_KEY fallback (recovery read). "
                    "A forward migration to the dedicated KEK will be attempted."
                )
                system_kek = self._get_kek(fallback=True)
                decrypted = AESGCM(system_kek).decrypt(nonce, payload, None)
                loaded_via_fallback = True

            data = json.loads(decrypted)

            self.current_version = data.get("current_version", 0)
            self.rotated_at = data.get("rotated_at", 0)
            self.keys = {
                int(v): base64.b64decode(k) for v, k in data.get("keys", {}).items()
            }
            self.blind_index_root_key = (
                base64.b64decode(data["blind_index_root_key"])
                if data.get("blind_index_root_key")
                else None
            )
            raw_peppers = data.get("pepper_keys", {}) or {}
            self.pepper_keys = {
                str(pid): base64.b64decode(secret)
                for pid, secret in raw_peppers.items()
            }
            self.current_key_source = self._detect_current_key_source(
                data.get("current_key_source")
            )
            self._loaded_via_fallback = loaded_via_fallback
            logger.info(
                f"Loaded keyring {self.path.name} with {len(self.keys)} key version(s)"
                + (
                    " (decrypted via PLEXICHAT_SYSTEM_KEY fallback)"
                    if loaded_via_fallback
                    else ""
                )
            )

            # Forward-migrate fallback-loaded keyrings under the dedicated KEK as
            # soon as it is available. This bounds the fallback window explicitly
            # instead of relying on some later incidental save. On load we attempt
            # migration but preserve recovery reads if the dedicated KEK is not yet
            # safe to use; write paths refuse unsafe operations until migrated.
            if loaded_via_fallback:
                self._attempt_fallback_migration_on_load()
        except (KeyringDecryptionError, KeyringMigrationError):
            raise
        except Exception as e:
            logger.critical(
                f"FATAL: Failed to decrypt keyring at {self.path}: {e}. "
                f"This usually means the KEK has changed since the keyring was created. "
                f"Restore the original keyring files and KEK from backup, "
                f"or set the correct KEK environment variable. "
                f"Keyring files: ~/.plexichat/data/system_keyring.json, "
                f"~/.plexichat/data/file_keyring.json, "
                f"~/.plexichat/data/message_keyring.json."
            )

            # If keyring decryption fails, the server cannot operate safely.
            try:
                # Drop ONLY the bounded, KEK-sensitive read-cache namespaces.
                # A bare ``*`` pattern would SCAN/DEL the shared keyspace
                # (Snowflake node-id leases, distributed locks, rate-limit
                # buckets, OTP replay claims, gateway/presence leases) on every
                # worker that sees a KEK mismatch mid-rotation. There is no
                # full-keyspace fallback: the decryption failure itself is the
                # fail-closed decision.
                count = _invalidate_kek_bound_cache()

                logger.warning(
                    f"KEK change detected or keyring corrupted. Invalidated {count} cache keys in bounded cache namespaces."
                )
            except Exception as ce:
                logger.error(
                    f"Failed to invalidate cache after keyring decryption failure: {ce}"
                )

            self.current_version = 0
            self.current_key_source = "unknown"
            self.keys = {}
            self.rotated_at = 0
            self.pepper_keys = {}
            self._loaded_via_fallback = False
            self._migration_blocked_reason = None

            raise KeyringDecryptionError(
                f"Keyring decryption failed for {self.path}: {e}. "
                f"Restore keyring files from backup or set correct KEK."
            )

    def _attempt_fallback_migration_on_load(self) -> None:
        """Attempt forward migration during load; preserve recovery on failure.

        Aligns with kek_migration semantics: if the dedicated KEK is not safely
        usable, fail loudly and block unsafe write operations while keeping the
        decrypted key material in memory so recovery reads remain possible.
        """
        if not self._loaded_via_fallback:
            return
        if not self.path.exists() or not self.keys:
            self._loaded_via_fallback = False
            return
        if self.kek_env_var == "PLEXICHAT_SYSTEM_KEY":
            self._loaded_via_fallback = False
            return

        try:
            self._migrate_fallback_to_dedicated_kek(strict=True)
        except KeyringMigrationError as e:
            # Loud failure surfaced at the migration boundary; preserve the
            # in-memory recovered state for read-only recovery, but block writes.
            self._migration_blocked_reason = str(e)
            logger.critical(
                "Keyring %s remains in fallback-recovery mode: reads are "
                "available from decrypted memory, but writes are refused until "
                "dedicated KEK %s is available and migration succeeds. %s",
                self.path.name,
                self.kek_env_var,
                e,
            )

    def _assert_safe_to_persist(self) -> None:
        """Raise if persisting this keyring would be unsafe.

        A keyring recovered via fallback must be rewrapped under its dedicated
        KEK before any persistence; otherwise writes would silently remain under
        the fallback/ambiguous state (or fail KEK semantics).
        """
        if self._migration_blocked_reason:
            raise KeyringMigrationError(
                f"Refusing unsafe write for {self.path.name}: keyring was "
                "recovered via PLEXICHAT_SYSTEM_KEY fallback but forward "
                f"migration to {self.kek_env_var} is blocked. "
                f"{self._migration_blocked_reason}"
            )

    def _migrate_fallback_to_dedicated_kek(self, strict: bool = False) -> bool:
        """Rewrap a fallback-loaded keyring under its dedicated KEK.

        Called while holding the keyring lock (from ``_load_from_disk`` or a
        write path). The keyring contents are already decrypted in memory from
        the ``PLEXICHAT_SYSTEM_KEY`` fallback path; this persists the same data
        under the dedicated KEK so the fallback window is explicit, bounded, and
        auditable.

        Returns:
            ``True`` if migration completed (or was not needed).

        Idempotent: only acts when ``_loaded_via_fallback`` is set and clears the
        flag after a successful atomic write.

        Fails loudly when the keyring was recovered via fallback but the
        dedicated KEK cannot be used for safe forward migration. The on-disk
        keyring is left unchanged to preserve recovery.
        """
        if not self._loaded_via_fallback:
            return True

        if not self.path.exists() or not self.keys:
            # Nothing persisted to migrate (e.g. brand-new/empty state).
            self._loaded_via_fallback = False
            self._migration_blocked_reason = None
            return True

        if self.kek_env_var == "PLEXICHAT_SYSTEM_KEY":
            # System keyrings have no separate dedicated fallback target.
            self._loaded_via_fallback = False
            self._migration_blocked_reason = None
            return True

        try:
            dedicated_kek = self._get_kek(fallback=False)
        except Exception as e:
            logger.critical(
                "KEK forward migration required but unsafe: keyring %s was "
                "decrypted via PLEXICHAT_SYSTEM_KEY fallback, however the "
                "dedicated KEK %s is unavailable (%s). On-disk keyring left "
                "unchanged for recovery; refusing unsafe operation. Restore the "
                "correct %s or run the kek_migration tool.",
                self.path.name,
                self.kek_env_var,
                e,
                self.kek_env_var,
            )
            raise KeyringMigrationError(
                f"Keyring {self.path.name} was loaded via PLEXICHAT_SYSTEM_KEY "
                f"fallback but dedicated KEK {self.kek_env_var} is unavailable; "
                "refusing unsafe operation (on-disk keyring unchanged, recovery "
                "reads remain possible via fallback)"
            ) from e

        if not dedicated_kek or len(dedicated_kek) != 32:
            logger.critical(
                "KEK forward migration refused for %s: dedicated KEK %s returned "
                "an invalid key (%s bytes). On-disk keyring unchanged.",
                self.path.name,
                self.kek_env_var,
                0 if not dedicated_kek else len(dedicated_kek),
            )
            raise KeyringMigrationError(
                f"Dedicated KEK {self.kek_env_var} is invalid for {self.path.name}; "
                "refusing unsafe migration"
            )

        logger.info(
            "KEK forward migration: rewrapping %s from PLEXICHAT_SYSTEM_KEY "
            "fallback to dedicated KEK %s (%d key version(s), %d pepper(s)).",
            self.path.name,
            self.kek_env_var,
            len(self.keys),
            len(self.pepper_keys),
        )
        # Persist the full keyring (including blind index root key) under the
        # dedicated KEK. _write_atomic always encrypts with fallback=False.
        self._write_atomic(include_blind_index_root_key=True)
        self._loaded_via_fallback = False
        self._migration_blocked_reason = None
        logger.info(
            "KEK forward migration complete: %s is now encrypted under dedicated "
            "KEK %s (idempotent, no data loss).",
            self.path.name,
            self.kek_env_var,
        )
        return True

    @property
    def needs_kek_migration(self) -> bool:
        """True if this keyring was recovered via fallback and is not yet
        rewrapped under its dedicated KEK."""
        return self._loaded_via_fallback

    def save(self):
        """Save keyring to disk, encrypted with KEK (acquires file lock).

        If the keyring was loaded via fallback decryption, this performs an
        explicit forward migration to the dedicated KEK (under the same lock)
        and fails loudly if that migration cannot be completed safely.
        """

        def _save_impl():
            if self._loaded_via_fallback or self._migration_blocked_reason:
                self._migrate_fallback_to_dedicated_kek(strict=True)
                self._assert_safe_to_persist()
                return
            self._write_atomic(include_blind_index_root_key=True)

        self._with_file_lock(_save_impl)

    def _write_atomic(self, include_blind_index_root_key: bool = False) -> None:
        """Build, encrypt, and atomically write the keyring payload.

        Caller is responsible for holding the appropriate lock (file+thread
        for ``save()``, just thread for ``_save_without_lock()``).

        Args:
            include_blind_index_root_key: When True, persist the
                ``blind_index_root_key`` field. Every full-file rewrite
                must pass True: this method replaces the whole payload, so
                omitting an already-loaded root key deletes it from disk and
                a later KEK rotation re-derives a different root, breaking
                every blind index. The flag is kept explicit only so a
                reader can see that the write is lossless.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True)

        raw_data = {
            "current_version": self.current_version,
            "current_key_source": self.current_key_source,
            "rotated_at": self.rotated_at,
            "keys": {
                str(v): base64.b64encode(k).decode("utf-8")
                for v, k in self.keys.items()
            },
            # Pepper secrets are key material: always persisted (never gated
            # by the blind-index flag) so they survive blind-index-only
            # writes and KEK-rotation re-encryption alike.
            "pepper_keys": {
                str(pid): base64.b64encode(secret).decode("utf-8")
                for pid, secret in self.pepper_keys.items()
            },
        }

        if include_blind_index_root_key:
            raw_data["blind_index_root_key"] = (
                base64.b64encode(self.blind_index_root_key).decode("utf-8")
                if self.blind_index_root_key
                else None
            )

        # Encrypt the keyring with current KEK
        kek = self._get_kek(fallback=False)
        aesgcm = AESGCM(kek)
        nonce = os.urandom(12)
        payload = aesgcm.encrypt(nonce, json.dumps(raw_data).encode(), None)

        final_data = {
            "nonce": base64.b64encode(nonce).decode(),
            "payload": base64.b64encode(payload).decode(),
        }

        # A unique temporary file per write: a fixed `<name>.tmp` was shared by
        # every process writing this keyring, so two concurrent saves could
        # replace the same path and the slower one would find it already moved.
        fd, temp_name = tempfile.mkstemp(
            prefix=f"{self.path.stem}.", suffix=".tmp", dir=str(self.path.parent)
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(final_data, f)

            # Restrict permissions (Unix only, Windows ignores)
            try:
                os.chmod(temp_path, 0o600)
            except (OSError, AttributeError):
                pass

            # Atomic swap
            os.replace(temp_path, self.path)
        finally:
            # Reached only if the swap did not happen (write/chmod failure).
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass

    def get_or_create_pepper(self, pepper_id: str) -> bytes:
        """Return the 32-byte pepper for ``pepper_id``, generating it on first use.

        The secret is generated with a CSRNG, persisted in this keyring
        (encrypted at rest by the keyring's KEK), and stable afterwards.
        The file is re-read under the lock first so concurrent processes or
        workers racing the first use converge on a single value instead of
        each persisting their own.
        """

        def _impl():
            if not _PEPPER_ID_RE.fullmatch(pepper_id):
                raise ValueError(f"invalid pepper id: {pepper_id!r}")
            # Refresh under the lock: another worker may have created this
            # pepper (or any other state) since this instance loaded.
            self._load_from_disk()
            existing = self.pepper_keys.get(pepper_id)
            if existing is not None:
                if len(existing) != 32:
                    raise KeyringDecryptionError(
                        f"pepper '{pepper_id}' in {self.path.name} is corrupt "
                        f"({len(existing)} bytes, expected 32)"
                    )
                return existing
            new_secret = secrets.token_bytes(32)
            self.pepper_keys[pepper_id] = new_secret
            logger.info(
                f"Generated new password pepper '{pepper_id}' in {self.path.name}"
            )
            self._save_without_lock()
            return new_secret

        return self._with_file_lock(_impl)

    def list_peppers(self) -> List[str]:
        """Return the sorted ids of stored password peppers."""

        def _impl():
            self._load_from_disk()
            return sorted(self.pepper_keys.keys())

        return self._with_file_lock(_impl)

    def get_key(self, version: Optional[int] = None) -> Tuple[int, bytes]:
        """Get a specific key version or the current one.

        Read-only fast path: once key material is loaded it is immutable
        (rotation only adds new versions), so a plain dict lookup is enough.
        Taking the thread + file lock here made every row of a batch decrypt
        open and flock the lock file just to read an already-cached key.
        """
        v = version if version is not None and version != 0 else self.current_version
        if self.keys and v in self.keys:
            return v, self.keys[v]

        def _get_key_impl():
            if not self.keys:
                # Another process (or xdist worker) may have created the first
                # key between our construction and this call, while our view of
                # the keyring was still empty. Generating a second version-1 key
                # overwrites theirs, and every peer that already loaded the old
                # one then fails to decrypt data written by the other with an
                # ``InvalidTag``. Re-read under the lock before generating.
                self._load_from_disk()
            if not self.keys:
                # Keyring is empty, generate new key
                new_key = AESGCM.generate_key(bit_length=256)
                self.current_version = 1
                self.current_key_source = "generated"
                self.keys[1] = new_key
                self.rotated_at = int(time.time())
                logger.info(f"Generated new key for keyring {self.path.name}")
                self._save_without_lock()

            v = (
                version
                if version is not None and version != 0
                else self.current_version
            )
            key = self.keys.get(v)
            if not key:
                raise ValueError(
                    f"Key version {v} not found in keyring "
                    f"(loaded versions: {sorted(self.keys)})"
                )
            return v, key

        return self._with_file_lock(_get_key_impl)

    def _save_without_lock(self):
        """Internal save without acquiring lock (caller must hold lock).

        Ensures any pending fallback->dedicated-KEK migration is applied before
        writing, so eligible writes never persist a fallback-derived keyring under
        ambiguous state.

        SECURITY: every full-file rewrite persists the blind-index root key.
        Omitting it here (the old behaviour) silently dropped already-persisted
        root material whenever a pepper was created or a data key was rotated.
        The next process then re-derived the root from the live KEK, which is
        indistinguishable while the KEK is unchanged -- but a later KEK
        rotation re-derives a *different* root and invalidates every blind
        index (email lookup, token lookup, IP/UA binding) at once. The root is
        deliberately independent of key rotation; only a full save may ever
        write the file.
        """
        if self._loaded_via_fallback or self._migration_blocked_reason:
            self._migrate_fallback_to_dedicated_kek(strict=True)
            self._assert_safe_to_persist()
            return
        self._write_atomic(include_blind_index_root_key=True)

    def rotate(self) -> int:
        """Generate a new key version and make it current."""

        def _rotate_impl():
            # Writing our in-memory key map back would silently drop any key
            # version (or pepper) a peer added since we loaded, so refresh the
            # whole record under the lock before incrementing the version.
            self._load_from_disk()
            new_version = self.current_version + 1
            new_key = AESGCM.generate_key(bit_length=256)
            self.keys[new_version] = new_key
            self.current_version = new_version
            self.current_key_source = "generated"
            self.rotated_at = int(time.time())
            logger.info(f"Rotated encryption key to version {new_version}")
            self._save_without_lock()
            return self.current_version

        return self._with_file_lock(_rotate_impl)

    def wrap(self, raw: bytes) -> str:
        """Encrypt ``raw`` with the current key and return a v2 envelope.

        Used by callers that need to wrap small key blobs (for example,
        channel-ratchet ``start_key`` material) at rest. The output is
        in the standard ``ENC:{version}:{base64(nonce||ct||tag)}``
        format and can be unwrapped with :meth:`unwrap`.
        """
        version, key = self.get_key()
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, raw, None)
        return f"ENC:{version}:{base64.b64encode(nonce + ciphertext).decode('utf-8')}"

    def unwrap(self, wrapped: str) -> bytes:
        """Reverse of :meth:`wrap`."""
        if not wrapped.startswith("ENC:"):
            raise KeyringDecryptionError("wrapped value is missing the ENC: prefix")
        version: Optional[int] = None
        try:
            parts = wrapped.split(":", 2)
            version = int(parts[1])
            _, key = self.get_key(version)
            blob = base64.b64decode(parts[2])
            nonce, ciphertext = blob[:12], blob[12:]
            return AESGCM(key).decrypt(nonce, ciphertext, None)
        except Exception as exc:
            raise KeyringDecryptionError(
                f"failed to unwrap value (key version {version}): {exc}"
            ) from exc
