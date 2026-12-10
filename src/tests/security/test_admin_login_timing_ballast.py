"""Admin denial paths must burn the same Argon2 work as a wrong password.

Regression: ``_DUMMY_ADMIN_PASSWORD_HASH`` was a bare Argon2id PHC. Password
verification now requires a pepper envelope, and
``EncryptionManager.verify_password`` rejects a bare PHC *before* it touches the
hasher. ``_burn_dummy_admin_password_verify`` therefore returned in
microseconds while a wrong-password attempt paid a full Argon2 verification,
leaking the unknown-admin / budget-denied state through response time.

Non-vacuity: the control pins the old bare-PHC shape and asserts the recorder
observes no verification for it, while the real burn must observe exactly one
(one configured pepper).
"""

import pytest
from argon2 import PasswordHasher

import src.utils.encryption as encryption
from src.utils.encryption.core.password import PasswordMixin

# The exact shape of the old constant: a bare Argon2id PHC, no pepper envelope.
_LEGACY_BARE_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"


class _RecordingHasher:
    """Delegate to a real Argon2 hasher while counting verifications."""

    def __init__(self, real):
        self._real = real
        self.verifications = 0

    def hash(self, password):
        return self._real.hash(password)

    def verify(self, hash_str, password):
        self.verifications += 1
        return self._real.verify(hash_str, password)

    def check_needs_rehash(self, hash_str):
        return self._real.check_needs_rehash(hash_str)


@pytest.fixture
def recording_manager(monkeypatch):
    """A password manager backed by one env pepper and a recording hasher."""
    import utils.config as config_mod

    monkeypatch.setenv("BALLAST_PEPPER_V1", "24" * 32)
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "encryption":
            return {
                "password_pepper": {
                    "enabled": True,
                    "current_id": "v1",
                    "peppers": {
                        "v1": {"source": "env", "env_var": "BALLAST_PEPPER_V1"}
                    },
                },
                "hsm": {},
            }
        return real_get(key, default)

    monkeypatch.setattr(config_mod, "get", fake_get)
    from src.utils.encryption import pepper as pepper_mod

    pepper_mod.reset_pepper_store()
    manager = PasswordMixin()
    recorder = _RecordingHasher(
        PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    )
    manager.password_hasher = recorder
    monkeypatch.setattr(encryption, "_get_manager", lambda: manager)
    try:
        yield recorder
    finally:
        pepper_mod.reset_pepper_store()


@pytest.mark.security
@pytest.mark.unit
def test_bare_argon2_hash_short_circuits_before_the_hasher(recording_manager):
    """Control: the old constant's shape never reaches the hasher."""
    assert encryption.verify_password("probe", _LEGACY_BARE_ARGON2) is False
    assert recording_manager.verifications == 0


@pytest.mark.security
@pytest.mark.unit
def test_admin_denial_ballast_runs_one_argon2_verification(recording_manager):
    from src.core.admin.auth.auth_mixin import _burn_dummy_admin_password_verify

    _burn_dummy_admin_password_verify("probe")
    assert recording_manager.verifications == 1
