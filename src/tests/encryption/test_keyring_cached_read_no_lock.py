"""PERF-52: cached keyring reads must not re-lock the keyring per message row."""

import base64

import pytest

from src.utils.encryption.core.keyring import Keyring
from src.utils.encryption.core.message_encryptor import MessageEncryptor

KEY = bytes(range(32))


def test_cached_key_reads_skip_lock_and_keep_per_row_aad(tmp_path):
    real = Keyring(
        tmp_path / "message_keyring.json", kek_env_var="PLEXICHAT_MESSAGE_KEY"
    )
    real.keys = {1: KEY}
    real.current_version = 1

    original_with_lock = real._with_file_lock
    calls = []

    def counted(func, *args, **kwargs):
        calls.append(1)
        return original_with_lock(func, *args, **kwargs)

    real._with_file_lock = counted
    enc = MessageEncryptor(keyring=real)

    blob1 = enc.encrypt_message("alpha", 101)
    blob2 = enc.encrypt_message("beta", 202)

    for _ in range(10):
        assert real.get_key() == (1, KEY)
        assert real.get_key(1) == (1, KEY)
    assert enc.decrypt_message(blob1, 101) == "alpha"
    assert enc.decrypt_message(blob2, 202) == "beta"
    assert len(calls) == 0, (
        f"cached key reads acquired the keyring lock {len(calls)} times; "
        "expected zero (one resolve per batch, not one per row)"
    )

    # Per-row AAD is still bound: a wrong message id fails the GCM tag check.
    with pytest.raises(ValueError):
        enc.decrypt_message(blob1, 999)
    # A tampered ciphertext still fails the GCM tag check.
    parts = blob2.split(":", 2)
    raw = bytearray(base64.b64decode(parts[2]))
    raw[-1] ^= 1
    tampered = f"{parts[0]}:{parts[1]}:{base64.b64encode(bytes(raw)).decode()}"
    with pytest.raises(ValueError):
        enc.decrypt_message(tampered, 202)
    assert len(calls) == 0

    # The locked path is still taken when the requested version is not cached.
    with pytest.raises(ValueError):
        real.get_key(99)
    assert len(calls) == 1
