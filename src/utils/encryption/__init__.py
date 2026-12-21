"""
Encryption utility module - Zero-friction encryption for Python applications.

Usage:
    # In main.py (setup once)
    import utils.encryption as encryption
    encryption.setup(worker_id=1)

    # In any other file (no setup needed)
    import utils.encryption as encryption

    # Password hashing
    hash_str = encryption.hash_password("my_password")
    is_valid = encryption.verify_password("my_password", hash_str)

    # Data encryption
    encrypted = encryption.encrypt_data("sensitive data")
    decrypted = encryption.decrypt_data(encrypted)

    # Snowflake IDs
    unique_id = encryption.generate_snowflake_id()

    # Digital signatures
    signature = encryption.sign_data(b"message", private_key)
    verified = encryption.verify_signature(b"message", signature, public_key)
"""

import os
from typing import Any, Optional, Tuple, cast
from .core import (
    EncryptionManager,
    Keyring,
    KeyringDecryptionError,
    KeyringMigrationError,
    SnowflakeGenerator,
    MessageEncryptor,
    generate_key_pair as _generate_key_pair,
    sign_data as _sign_data,
    verify_signature as _verify_signature,
)
from .hkdf import derive_key as _derive_key
from .channel_ratchet import (
    ChannelRatchetManager as _ChannelRatchetManager,
    WIRE_PREFIX as _RATCHET_WIRE_PREFIX,
)

_encryption_manager: Optional[EncryptionManager] = None
_snowflake_generator: Optional[SnowflakeGenerator] = None
_message_encryptor: Optional[MessageEncryptor] = None
_ratchet_manager: Optional[_ChannelRatchetManager] = None
_setup_called = False
# True when worker/datacenter ids were pinned via config or env; in that case
# Valkey coordination must not overwrite the operator's explicit choice.
_snowflake_node_id_explicit = False


def argon2_params_from_config(
    encryption_config: Optional[dict] = None,
) -> dict:
    """Map the ``encryption.argon2`` config block to hasher keyword arguments.

    Single source of truth for the config -> hasher wiring. Every parameter
    declared in the defaults is forwarded, so a key cannot be silently dropped
    by one of the call sites (``hash_length`` and ``salt_length`` used to be).
    """
    argon2 = (encryption_config or {}).get("argon2", {}) or {}
    return {
        "argon2_time_cost": argon2.get("time_cost", 3),
        "argon2_memory_cost": argon2.get("memory_cost", 65536),
        "argon2_parallelism": argon2.get("parallelism", 2),
        "argon2_hash_length": argon2.get("hash_length", 32),
        "argon2_salt_length": argon2.get("salt_length", 16),
    }


def setup(
    worker_id: Optional[int] = None,
    datacenter_id: Optional[int] = None,
    epoch_timestamp: Optional[int] = None,
    argon2_time_cost: int = 3,
    argon2_memory_cost: int = 65536,
    argon2_parallelism: int = 2,
    argon2_hash_length: int = 32,
    argon2_salt_length: int = 16,
):
    """
    Setup the encryption utilities. Optional - uses defaults if not called.

    Args:
        worker_id (int | None): Worker ID for Snowflake generation (0-31,
            5-bit). ``None`` (the default) derives a per-replica identity
            from ``PLEXICHAT_WORKER_ID`` / hostname / PID so scaled workers
            cannot collide; pass an int only for explicit pinning.
        datacenter_id (int | None): Datacenter ID for Snowflake generation
            (0-31, 5-bit). ``None`` derives it the same way as worker_id.
        epoch_timestamp (int): Custom epoch timestamp in milliseconds.
        argon2_time_cost (int): Time cost for Argon2 (iterations).
        argon2_memory_cost (int): Memory cost for Argon2 in KiB.
        argon2_parallelism (int): Parallelism factor for Argon2.
        argon2_hash_length (int): Argon2 output (tag) length in bytes.
        argon2_salt_length (int): Argon2 salt length in bytes.
    """
    global _encryption_manager, _snowflake_generator, _setup_called
    global _snowflake_node_id_explicit

    _snowflake_node_id_explicit = (
        worker_id is not None
        or datacenter_id is not None
        or os.environ.get("PLEXICHAT_WORKER_ID") is not None
        or os.environ.get("PLEXICHAT_DATACENTER_ID") is not None
    )

    _encryption_manager = EncryptionManager(
        argon2_time_cost=argon2_time_cost,
        argon2_memory_cost=argon2_memory_cost,
        argon2_parallelism=argon2_parallelism,
        argon2_hash_length=argon2_hash_length,
        argon2_salt_length=argon2_salt_length,
    )

    _snowflake_generator = SnowflakeGenerator(
        worker_id=worker_id,
        datacenter_id=datacenter_id,
        epoch_timestamp=epoch_timestamp,
    )

    _setup_called = True
    # Argon2 params changed -> cached pepper store may hold stale dummy
    # state; refresh lazily on next use.
    try:
        from .pepper import reset_pepper_store

        reset_pepper_store()
    except Exception as exc:
        # The store is rebuilt lazily on next use, so a failed reset cannot
        # break setup - but it must be reported rather than swallowed.
        import utils.logger as logger

        logger.debug(f"pepper store reset failed during setup: {exc}")


def snowflake_node_id_is_explicit() -> bool:
    """True when worker/datacenter ids were pinned via config or environment."""
    return _snowflake_node_id_explicit


def set_snowflake_node_id(node_id: int) -> None:
    """Rebind the process-wide Snowflake generator to a coordinated node id.

    ``node_id`` is the shared 10-bit identity (5-bit datacenter in the high
    bits, 5-bit worker in the low bits) claimed from Valkey at startup.
    """
    node_id &= 0x3FF
    _get_snowflake().rebind_node_id(node_id & 0x1F, (node_id >> 5) & 0x1F)


def _get_manager() -> EncryptionManager:
    """Internal: Get or create encryption manager instance."""
    global _encryption_manager, _setup_called

    if not _setup_called:
        _encryption_manager = EncryptionManager()
        _setup_called = True

    if _encryption_manager is None:
        raise RuntimeError("Encryption manager could not be initialized.")
    return _encryption_manager


def _get_snowflake() -> SnowflakeGenerator:
    """Internal: Get or create snowflake generator instance."""
    global _snowflake_generator, _setup_called

    if _snowflake_generator is None:
        _snowflake_generator = SnowflakeGenerator()

    return _snowflake_generator


def _get_message_encryptor() -> MessageEncryptor:
    """Internal: Get or create message encryptor instance."""
    global _message_encryptor

    if _message_encryptor is None:
        _message_encryptor = MessageEncryptor()

    return _message_encryptor


def _get_ratchet_manager() -> Optional[_ChannelRatchetManager]:
    """Internal: Get or create a default channel ratchet manager.

    The manager is only created lazily when the database is available.
    Callers that know they have a database should construct their own
    manager via :class:`ChannelRatchetManager` and pass it in via
    ``ratchet_manager=`` instead of relying on this singleton.
    """
    global _ratchet_manager
    if _ratchet_manager is not None:
        return _ratchet_manager
    try:
        from src.core.database import Database

        db = Database()
    except Exception:
        return None
    try:
        is_connected = bool(getattr(db, "is_connected", lambda: False)())
    except Exception:
        is_connected = False
    if not is_connected:
        try:
            # ``Database.connect`` is declared with a protocol-typed ``self``
            # whose mutable interval attrs are float, while the concrete
            # singleton stores ints — a static-only mismatch. The runtime
            # method is present and callable, so opt out of static binding.
            cast(Any, db).connect()
        except Exception:
            return None
    _ratchet_manager = _ChannelRatchetManager(db)
    return _ratchet_manager


def get_ratchet_manager(db: Optional[object] = None) -> _ChannelRatchetManager:
    """Public accessor for the channel ratchet manager.

    When ``db`` is provided, a fresh manager bound to that database
    is returned (and cached). Otherwise the module-level singleton
    is returned, creating it on first use.
    """
    global _ratchet_manager
    if db is not None:
        return _ChannelRatchetManager(db)
    if _ratchet_manager is None:
        _ratchet_manager = _get_ratchet_manager() or _ChannelRatchetManager(_LazyDb())
    return _ratchet_manager


class _LazyDb:
    """Lazy database proxy used only when no explicit db is provided.

    The proxy defers ``Database`` instantiation until a method is
    actually called, so importing :mod:`utils.encryption` does not
    eagerly open a connection.
    """

    def __getattr__(self, name: str) -> object:
        from src.core.database import Database

        db = Database()
        try:
            is_connected = bool(getattr(db, "is_connected", lambda: False)())
        except Exception:
            is_connected = False
        if not is_connected:
            try:
                cast(Any, db).connect()
            except Exception as exc:
                # Without this, every later call on the proxy failed with a
                # confusing attribute error on a disconnected database.
                raise RuntimeError(
                    f"lazy database connection failed for {name!r}: {exc}"
                ) from exc
        return getattr(db, name)


def hkdf_derive(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = 32,
) -> bytes:
    """Convenience wrapper around :func:`src.utils.encryption.hkdf.derive_key`."""
    return _derive_key(ikm, salt=salt, info=info, length=length)


def hash_password(password: str) -> str:
    """
    Hash a password using Argon2id.

    Args:
        password (str): The password to hash.

    Returns:
        str: The hashed password (includes salt and parameters).
    """
    return _get_manager().hash_password(password)


def verify_password(password: str, hash_str: str) -> bool:
    """
    Verify a password against its hash.

    Args:
        password (str): The password to verify.
        hash_str (str): The hash to verify against.

    Returns:
        bool: True if password matches, False otherwise.
    """
    return _get_manager().verify_password(password, hash_str)


def needs_password_rehash(hash_str: str) -> bool:
    """True when a stored hash should be upgraded (stale pepper/params)."""
    try:
        return bool(_get_manager().needs_rehash(hash_str))
    except Exception:
        return False


def password_pepper_id(hash_str: str) -> Optional[str]:
    """Pepper id for a peppered hash, else None (legacy)."""
    try:
        return _get_manager().get_password_pepper_id(hash_str)
    except Exception:
        return None


def encrypt_data(
    data: str, key: Optional[bytes] = None, context: Optional[str] = None
) -> str:
    """
    Encrypt data using AES-256-GCM.

    Args:
        data (str): The data to encrypt.
        key (bytes, optional): Encryption key. If None, uses derived key.
        context (str, optional): Additional Authenticated Data (AAD) for integrity binding.

    Returns:
        str: Base64-encoded encrypted data with nonce and tag.
    """
    return _get_manager().encrypt_data(data, key, context)


def decrypt_data(
    encrypted_data: str, key: Optional[bytes] = None, context: Optional[str] = None
) -> str:
    """
    Decrypt data using AES-256-GCM.

    Args:
        encrypted_data (str): Base64-encoded encrypted data.
        key (bytes, optional): Decryption key. If None, uses derived key.
        context (str, optional): Additional Authenticated Data (AAD) used during encryption.

    Returns:
        str: Decrypted data.
    """
    return _get_manager().decrypt_data(encrypted_data, key, context)


def get_decryption_key(version: Optional[int] = None) -> Optional[bytes]:
    """Return the keyring key for ``version`` without performing a decrypt.

    Batch readers resolve the key once per request and pass it to
    :func:`decrypt_data` instead of paying the keyring thread+file lock,
    keyring lookup and AES-GCM setup on every row. ``None`` is returned
    when no key is available (the caller then falls back to the normal
    decrypt path, which raises the usual integrity error).
    """
    try:
        _, key = _get_manager().keyring.get_key(version)
        return key
    except Exception:
        return None


def blind_index(data: str, scope: str) -> str:
    """
    Generate a keyed hash for searching encrypted fields.

    Args:
        data (str): The data to index.
        scope (str): The scope/context for the index.

    Returns:
        str: Hex-encoded blind index.
    """
    return _get_manager().blind_index(data, scope)


def blind_index_scope_key(scope: str) -> bytes:
    """Derive the per-scope blind-index subkey once for a batch of values.

    The subkey is an invariant of (root key, scope); batch callers derive it
    once and pass it to :func:`blind_index_with_key` for every value.
    """
    return _get_manager().blind_index_scope_key(scope)


def blind_index_with_key(data: str, index_key: bytes) -> str:
    """Blind-index one value under a subkey from :func:`blind_index_scope_key`."""
    return _get_manager().blind_index_with_key(data, index_key)


def fast_blind_index(data: str, scope: str) -> str:
    """Backwards-compatible alias for blind_index."""
    return _get_manager().fast_blind_index(data, scope)


def generate_key_pair() -> Tuple[bytes, bytes]:
    """
    Generate an Ed25519 key pair for digital signatures.

    Returns:
        Tuple[bytes, bytes]: (private_key, public_key)
    """
    return _generate_key_pair()


def sign_data(data: bytes, private_key: bytes) -> bytes:
    """
    Sign data using Ed25519.

    Args:
        data (bytes): Data to sign.
        private_key (bytes): Ed25519 private key.

    Returns:
        bytes: Signature.
    """
    return _sign_data(data, private_key)


def verify_signature(data: bytes, signature: bytes, public_key: bytes) -> bool:
    """
    Verify a signature using Ed25519.

    Args:
        data (bytes): Original data.
        signature (bytes): Signature to verify.
        public_key (bytes): Ed25519 public key.

    Returns:
        bool: True if signature is valid, False otherwise.
    """
    return _verify_signature(data, signature, public_key)


def generate_snowflake_id() -> int:
    """
    Generate a unique Snowflake ID.

    Returns:
        int: 64-bit unique identifier.
    """
    return _get_snowflake().generate()


def parse_snowflake_id(snowflake_id: int | str) -> dict:
    """
    Parse a Snowflake ID into its components.

    Args:
        snowflake_id (int | str): The Snowflake ID to parse. Numeric strings
            are accepted because IDs serialize as strings in JSON.

    Returns:
        dict: Dictionary with timestamp, datacenter_id, worker_id, and sequence.
    """
    return _get_snowflake().parse(snowflake_id)


# === Message Encryption (at rest) ===


def encrypt_message(
    content: str,
    message_id: Optional[int] = None,
    *,
    conversation_id: Optional[int] = None,
    ratchet_manager: Optional[_ChannelRatchetManager] = None,
) -> str:
    """
    Encrypt message content for storage at rest.

    When ``conversation_id`` and ``ratchet_manager`` are both provided,
    the new v3 channel ratchet is used and the resulting envelope is
    ``ENC:3:{interval_id}:{base64(...)}``. Otherwise the legacy
    per-message keyring (``ENC:1:`` or ``ENC:2:``) is used.

    Args:
        content (str): The plaintext message content.
        message_id (int, optional): Message ID for additional integrity
            protection.
        conversation_id (int, optional): Conversation ID. When
            supplied together with ``ratchet_manager``, enables the
            v3 ratchet path.
        ratchet_manager: Optional pre-built ratchet manager. When
            ``None`` and ``conversation_id`` is provided, the module
            singleton is used.

    Returns:
        str: Encrypted content with prefix marker (ENC:1:..., ENC:2:...,
        or ENC:3:...).
    """
    if conversation_id is not None:
        manager = ratchet_manager or _get_ratchet_manager()
        if manager is not None and message_id is not None:
            result = manager.encrypt(
                conversation_id=int(conversation_id),
                message_id=int(message_id),
                plaintext=content.encode("utf-8"),
            )
            return result.envelope
    return _get_message_encryptor().encrypt_message(content, message_id)


def decrypt_message(
    encrypted_content: str,
    message_id: Optional[int] = None,
    *,
    conversation_id: Optional[int] = None,
    ratchet_manager: Optional[_ChannelRatchetManager] = None,
) -> str:
    """
    Decrypt message content from storage.
    Automatically detects legacy plaintext messages and returns them
    unchanged, and dispatches between the v3 ratchet envelope and
    the legacy v1/v2 envelopes.

    Args:
        encrypted_content (str): The encrypted content (or legacy
            plaintext).
        message_id (int, optional): Message ID used during encryption.
        conversation_id (int, optional): Conversation ID. Required to
            decrypt v3 envelopes.
        ratchet_manager: Optional pre-built ratchet manager. When
            ``None`` and the envelope is v3, the module singleton is
            used.

    Returns:
        str: Decrypted plaintext content.

    Raises:
        ValueError: If decryption fails (corrupted data or wrong key).
    """
    if encrypted_content.startswith(_RATCHET_WIRE_PREFIX):
        if conversation_id is None or message_id is None:
            raise ValueError(
                "v3 ratchet envelope requires both conversation_id and message_id"
            )
        manager = ratchet_manager or _get_ratchet_manager()
        if manager is None:
            raise ValueError("no ratchet manager available to decrypt v3 envelope")
        plaintext = manager.decrypt(
            conversation_id=int(conversation_id),
            message_id=int(message_id),
            envelope=encrypted_content,
        )
        return plaintext.decode("utf-8")
    return _get_message_encryptor().decrypt_message(encrypted_content, message_id)


def is_message_encrypted(content: str) -> bool:
    """
    Check if message content is encrypted.

    Args:
        content (str): The message content to check.

    Returns:
        bool: True if content has encryption prefix, False otherwise.
    """
    return _get_message_encryptor().is_encrypted(content)


def is_message_key_auto_generated() -> bool:
    """
    Check if the message encryption key was auto-generated.
    Used for startup warnings to remind users to back up the key.

    Returns:
        bool: True if key was auto-generated, False if loaded from existing file.
    """
    return _get_message_encryptor().is_key_auto_generated()


def rotate_keys(force: bool = False) -> bool:
    """
    Rotate encryption keys if rotation period has passed.

    Args:
        force (bool): Force rotation regardless of time.

    Returns:
        bool: True if keys were rotated.
    """
    return _get_manager().rotate_keys(force)


# === File Encryption (at rest) ===


def encrypt_file(data: bytes, aad: Optional[bytes] = None) -> bytes:
    """
    Encrypt file data for storage at rest.

    Args:
        data (bytes): Raw file bytes.
        aad (bytes, optional): Additional Authenticated Data (e.g., file path).

    Returns:
        bytes: Encrypted blob with header.
    """
    from .file_encryption import encrypt_file as _encrypt_file

    return _encrypt_file(data, aad)


def decrypt_file(blob: bytes, aad: Optional[bytes] = None) -> bytes:
    """
    Decrypt file data from storage.

    Args:
        blob (bytes): Encrypted blob with header.
        aad (bytes, optional): Additional Authenticated Data used during encryption.

    Returns:
        bytes: Decrypted file data.
    """
    from .file_encryption import decrypt_file as _decrypt_file

    return _decrypt_file(blob, aad)


__all__ = [
    "EncryptionManager",
    "Keyring",
    "KeyringDecryptionError",
    "KeyringMigrationError",
    "SnowflakeGenerator",
    "MessageEncryptor",
    "setup",
    "hash_password",
    "verify_password",
    "needs_password_rehash",
    "password_pepper_id",
    "encrypt_data",
    "decrypt_data",
    "get_decryption_key",
    "generate_key_pair",
    "sign_data",
    "verify_signature",
    "generate_snowflake_id",
    "parse_snowflake_id",
    "snowflake_node_id_is_explicit",
    "set_snowflake_node_id",
    "encrypt_message",
    "decrypt_message",
    "is_message_encrypted",
    "is_message_key_auto_generated",
    "rotate_keys",
    "encrypt_file",
    "decrypt_file",
    "get_ratchet_manager",
    "hkdf_derive",
]
