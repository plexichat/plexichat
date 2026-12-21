"""Argon2 hasher parameters actually reach the hasher.

``encryption.argon2`` declares time/memory/parallelism *and* hash_length /
salt_length. The first three were wired into the hasher while the last two were
silently dropped at both config call sites, so an operator asking for a longer
salt or digest still got the 16/32-byte defaults. These tests pin the full
config -> hasher mapping, the per-hash parameter record that ``needs_rehash``
compares against, and the structural floors on the two length knobs.
"""

import base64
import secrets

import pytest


@pytest.fixture
def pepper_env(monkeypatch):
    """Ephemeral env-backed pepper so hashing never touches the real keyring."""
    import utils.config as config_mod
    from src.utils.encryption import pepper as pepper_mod

    monkeypatch.setenv("ARGON2_CONFIG_TEST_PEPPER_V1", secrets.token_hex(32))
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "encryption":
            return {
                "password_pepper": {
                    "enabled": True,
                    "current_id": "v1",
                    "peppers": {
                        "v1": {
                            "source": "env",
                            "env_var": "ARGON2_CONFIG_TEST_PEPPER_V1",
                        }
                    },
                },
                "hsm": {},
            }
        return real_get(key, default)

    monkeypatch.setattr(config_mod, "get", fake_get)
    pepper_mod.reset_pepper_store()
    yield
    pepper_mod.reset_pepper_store()


def _phc_parts(envelope):
    from src.utils.encryption.pepper import parse_envelope

    parsed = parse_envelope(envelope)
    assert parsed is not None, f"expected pepper envelope, got {envelope!r}"
    return parsed[1].split("$")


def _salt_and_digest_lengths(envelope):
    parts = _phc_parts(envelope)
    salt = base64.b64decode(parts[4] + "=" * (-len(parts[4]) % 4))
    digest = base64.b64decode(parts[5] + "=" * (-len(parts[5]) % 4))
    return len(salt), len(digest)


_BASE = dict(argon2_time_cost=1, argon2_memory_cost=8192, argon2_parallelism=1)


def _manager(**overrides):
    from src.utils.encryption.core import EncryptionManager

    return EncryptionManager(**{**_BASE, **overrides})


def test_manager_honors_custom_salt_and_hash_length(pepper_env):
    mgr = _manager(argon2_hash_length=48, argon2_salt_length=24)
    assert _salt_and_digest_lengths(mgr.hash_password("Params123!")) == (24, 48)


def test_setup_forwards_all_configured_argon2_lengths(pepper_env):
    import src.utils.encryption as encryption

    saved = (
        encryption._encryption_manager,
        encryption._snowflake_generator,
        encryption._setup_called,
        encryption._snowflake_node_id_explicit,
    )
    try:
        encryption.setup(
            worker_id=1,
            datacenter_id=1,
            argon2_hash_length=48,
            argon2_salt_length=24,
            **_BASE,
        )
        assert _salt_and_digest_lengths(encryption.hash_password("Params123!")) == (
            24,
            48,
        )
    finally:
        (
            encryption._encryption_manager,
            encryption._snowflake_generator,
            encryption._setup_called,
            encryption._snowflake_node_id_explicit,
        ) = saved


@pytest.mark.parametrize(
    "override",
    [{"argon2_salt_length": 7}, {"argon2_hash_length": 15}],
    ids=["salt", "hash"],
)
def test_structural_length_floors_are_enforced(override):
    with pytest.raises(ValueError):
        _manager(**override)


@pytest.mark.parametrize(
    "override",
    [
        {"argon2_time_cost": 2},
        {"argon2_memory_cost": 16384},
        {"argon2_parallelism": 2},
        {"argon2_hash_length": 48},
        {"argon2_salt_length": 24},
    ],
    ids=["time_cost", "memory_cost", "parallelism", "hash_length", "salt_length"],
)
def test_needs_rehash_covers_every_argon2_parameter(pepper_env, override):
    """Params live in each hash's PHC, so a config change triggers an upgrade."""
    stored = _manager().hash_password("UpgradeMe123!")
    # The stored hash records its own parameters, independent of the config.
    assert "m=8192" in stored and "t=1" in stored and "p=1" in stored

    assert _manager().needs_rehash(stored) is False
    upgraded = _manager(**override)
    assert upgraded.needs_rehash(stored) is True
    # Verification uses the hash's own parameters, so the old hash still works.
    assert upgraded.verify_password("UpgradeMe123!", stored) is True
