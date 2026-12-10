"""Regression: full keyring rewrites must preserve the blind-index root key.

``blind_index_root_key`` is derived from the KEK only when it is not present on
disk. Dropping it from a rewrite is invisible while the KEK is unchanged
(re-derivation yields the same bytes), but a later KEK rotation re-derives from
the *new* KEK and silently invalidates every blind index at once -- e-mail and
API-token lookups stop resolving and IP/UA binding mismatches. The locked write
paths (``get_or_create_pepper`` / ``rotate``) used to rewrite the whole payload
without this field; these tests pin that they preserve it and prove the
consequence across a simulated KEK rotation.
"""

import base64
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.utils.encryption.core.keyring import Keyring


def _persisted_payload(path, kek):
    """Decrypt the on-disk keyring payload with ``kek``."""
    raw = json.loads(path.read_text())
    plaintext = AESGCM(kek).decrypt(
        base64.b64decode(raw["nonce"]),
        base64.b64decode(raw["payload"]),
        None,
    )
    return json.loads(plaintext)


def _encoded(value):
    return base64.b64encode(value).decode("utf-8")


@pytest.fixture
def kek_env(monkeypatch):
    """Point the system keyring at a fresh, valid KEK from the environment."""
    kek = os.urandom(32)
    monkeypatch.setenv("PLEXICHAT_SYSTEM_KEY", kek.hex())
    return kek


@pytest.mark.unit
@pytest.mark.encryption
class TestBlindIndexRootPersistence:
    def test_pepper_creation_keeps_root_key(self, tmp_path, kek_env):
        path = tmp_path / "system_keyring.json"
        keyring = Keyring(path)
        keyring.get_key()
        root = keyring.get_blind_index_root_key()

        keyring.get_or_create_pepper("v1")

        persisted = _persisted_payload(path, kek_env)
        assert persisted.get("blind_index_root_key") == _encoded(root)

    def test_data_key_rotation_keeps_root_key(self, tmp_path, kek_env):
        path = tmp_path / "system_keyring.json"
        keyring = Keyring(path)
        keyring.get_key()
        root = keyring.get_blind_index_root_key()

        keyring.rotate()

        persisted = _persisted_payload(path, kek_env)
        assert persisted.get("blind_index_root_key") == _encoded(root)

    def test_root_key_survives_kek_rotation(self, tmp_path, kek_env, monkeypatch):
        path = tmp_path / "system_keyring.json"
        keyring = Keyring(path)
        keyring.get_key()
        root = keyring.get_blind_index_root_key()
        # This write is what used to drop the root key from disk.
        keyring.get_or_create_pepper("v1")

        # Simulate the operator rotating the KEK: the payload is preserved
        # verbatim and only its key-encryption key changes.
        payload = _persisted_payload(path, kek_env)
        new_kek = os.urandom(32)
        nonce = os.urandom(12)
        sealed = AESGCM(new_kek).encrypt(nonce, json.dumps(payload).encode(), None)
        path.write_text(
            json.dumps(
                {
                    "nonce": base64.b64encode(nonce).decode(),
                    "payload": base64.b64encode(sealed).decode(),
                }
            )
        )
        monkeypatch.setenv("PLEXICHAT_SYSTEM_KEY", new_kek.hex())

        rotated = Keyring(path)

        assert rotated.get_blind_index_root_key() == root
