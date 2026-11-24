"""
Blind index mixin - Keyed hashes for searching encrypted fields.

Part of the EncryptionManager composite class.
"""

import hashlib

from .protocol import EncryptionCoreProtocol

try:
    import xxhash

    XXHASH_AVAILABLE = True
except ImportError:
    xxhash = None
    XXHASH_AVAILABLE = False


class BlindIndexMixin(EncryptionCoreProtocol):
    """Mixin providing blind index generation for encrypted field search."""

    def blind_index_scope_key(self, scope: str) -> bytes:
        """Derive the per-scope BLAKE2b subkey once for a batch of indexes.

        The subkey depends only on the blind-index root key and ``scope``,
        never on the indexed value. Callers that index many values under one
        scope (message content tokens, device push tokens, ...) can derive it
        once and reuse it for the whole batch instead of paying a keyed hash
        per item. The root key is read at call time, so a KEK/keyring rotation
        cannot leave a stale subkey cached across requests.
        """
        root_key = self.keyring.get_blind_index_root_key()
        return hashlib.blake2b(root_key, key=scope.encode(), digest_size=32).digest()

    def blind_index_with_key(self, data: str, index_key: bytes) -> str:
        """Hash one value under an already-derived per-scope subkey."""
        return hashlib.blake2b(
            data.lower().strip().encode(), key=index_key, digest_size=32
        ).hexdigest()

    def blind_index(self, data: str, scope: str) -> str:
        """
        Generate a keyed hash for searching encrypted fields.

        Uses a dedicated root key for blind indexes to allow KEK rotation
        without breaking indexes.

        The root key is derived deterministically from the KEK (and
        persisted on first use) so that every manager instance produces
        the same index for the same value.
        """
        return self.blind_index_with_key(data, self.blind_index_scope_key(scope))

    def fast_blind_index(self, data: str, scope: str) -> str:
        """Backwards-compatible alias for blind_index."""
        return self.blind_index(data, scope)

    def legacy_fast_blind_index(self, data: str, scope: str) -> str:
        """
        Legacy xxhash based blind index to support verifying older access tokens
        that haven't been regenerated yet.
        """
        if not XXHASH_AVAILABLE or xxhash is None:
            return ""

        kek = self.keyring._get_kek()
        seed_bytes = hashlib.blake2b(kek, key=scope.encode(), digest_size=8).digest()
        seed = int.from_bytes(seed_bytes, byteorder="big")

        return xxhash.xxh64(data.lower().strip().encode(), seed=seed).hexdigest()
