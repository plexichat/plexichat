"""KMS-backed KEK source.

Resolves the Key Encryption Key from an external secret manager / KMS via the
pluggable secret layer (``secretref:<backend>:<ref>``). This lets the root key
live in Vault/AWS/GCP/Azure instead of ``.env`` while keeping the same 32-64 byte
key-material contract the rest of the vault enforces.

Configured under ``encryption.kms``::

    encryption:
      kms:
        enabled: true
        key_ref: secretref:aws:prod/plexichat/kek#material
"""

from __future__ import annotations

from typing import Any, Optional

from .errors import VaultPolicyError


def load_kms_config() -> dict[str, Any]:
    """Read ``encryption.kms`` from the live config (empty dict on failure)."""
    try:
        import utils.config as config

        raw = config.get("encryption", {}).get("kms", {}) or {}
        return dict(raw)
    except Exception:
        return {}


def kms_enabled() -> bool:
    return bool(load_kms_config().get("enabled", False))


def get_kms_key() -> Optional[bytes]:
    """Resolve and validate the KMS-sourced KEK, or ``None`` when disabled."""
    cfg = load_kms_config()
    if not cfg.get("enabled", False):
        return None
    key_ref = cfg.get("key_ref")
    if not key_ref or not isinstance(key_ref, str):
        raise VaultPolicyError(
            "encryption.kms.enabled is true but encryption.kms.key_ref is unset; "
            "set it to a 'secretref:<backend>:<ref>' value"
        )
    try:
        from utils.secretrefs import resolve as resolve_secret
    except Exception as exc:  # pragma: no cover - package present in app
        raise VaultPolicyError(f"KMS backend unavailable: {exc}") from exc
    raw = resolve_secret(key_ref)
    from .env_keys import decode_env_key
    from ..kek_validation import validate_kek

    key = decode_env_key(raw, context="encryption.kms.key_ref")
    return validate_kek(key, source="kms", context="encryption.kms.key_ref")
