"""Tests for the KMS-backed KEK source."""

import os

import utils.config as config
from utils.encryption.vault import vault


def _reset_vault():
    vault._master_key = None
    vault._source = None


def test_kms_kek_resolves_and_is_secure_source(monkeypatch):
    _reset_vault()
    monkeypatch.delenv("PLEXICHAT_SYSTEM_KEY", raising=False)
    monkeypatch.setenv("PX_KMS_KEK", os.urandom(32).hex())

    def fake_get(key, default=None):
        if key == "encryption":
            return {
                "kms": {"enabled": True, "key_ref": "secretref:env:PX_KMS_KEK"},
                "hsm": {"enabled": False},
                "tpm": {"enabled": False},
            }
        return default

    monkeypatch.setattr(config, "get", fake_get)
    key = vault.get_kek()
    assert len(key) == 32
    assert vault.get_source() == "kms"
    assert vault.is_using_secure_source() is True


def test_kms_disabled_returns_none(monkeypatch):
    monkeypatch.setattr(
        config,
        "get",
        lambda key, default=None: (
            {"kms": {"enabled": False}} if key == "encryption" else default
        ),
    )
    from utils.encryption.vault.kms import get_kms_key

    assert get_kms_key() is None
