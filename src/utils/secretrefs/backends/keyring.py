"""Keyring-backed secret backend (``secretref:keyring:system``).

Exposes the process Key Encryption Key (KEK) resolved by the hardware vault as a
secret value (Base64). This lets a deployment reference the root key from config
without duplicating it into ``.env`` — the vault already sources it from env,
HSM, TPM, KMS or the machine-local keyring.
"""

from __future__ import annotations

import base64

from ..base import SecretProvider, SecretResolutionError


class KeyringProvider(SecretProvider):
    """Resolve the active KEK from the encryption vault."""

    name = "keyring"
    ttl_seconds = 0.0

    def fetch(self, reference: str) -> str:
        ref = reference.split("#", 1)[0].strip().lower()
        if ref not in ("system", "kek", ""):
            raise SecretResolutionError(
                "keyring secretref only supports 'system' (the active KEK); "
                f"got {reference!r}"
            )
        try:
            from utils.encryption.vault import vault
        except Exception as exc:  # pragma: no cover - import-time only
            raise SecretResolutionError(f"keyring backend unavailable: {exc}") from exc
        try:
            kek = vault.get_kek()
        except Exception as exc:
            raise SecretResolutionError(
                f"could not resolve KEK from the vault: {exc}"
            ) from exc
        return base64.b64encode(kek).decode("ascii")
