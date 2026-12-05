"""Absolute minimum password-length floor on the shared policy.

``validate_password`` hard-caps the configured *maximum* so a weakened or
malicious operator config cannot push unbounded input into Argon2. The other
end of the range had no equivalent ceiling: every credential-setting path
(register, change_password, reset_password and the admin setters) funnels
through this validator, so lowering ``authentication.password.min_length`` and
switching off the composition checks let any of those paths accept a
one-character password. Pin the symmetric floor here.
"""

from src.core.auth import passwords as pwd_module


# Deliberately weakened operator policy: the very configuration the max-length
# ceiling already defends against from the other direction.
_WEAK_POLICY = {
    "min_length": 1,
    "max_length": 128,
    "require_uppercase": False,
    "require_lowercase": False,
    "require_digit": False,
    "require_special": False,
    "reject_common_passwords": False,
}


def _use_policy(monkeypatch, **overrides):
    policy = dict(_WEAK_POLICY, **overrides)
    monkeypatch.setattr(pwd_module, "get_password_config", lambda: policy)


def test_absolute_minimum_length_wins_over_misconfigured_min_length(monkeypatch):
    """A one-character credential is refused no matter what config says."""
    _use_policy(monkeypatch)
    result = pwd_module.validate_password("a")
    assert result.valid is False
    assert any("at least 12" in issue for issue in result.issues)


def test_floor_does_not_reject_a_compliant_password(monkeypatch):
    """Non-vacuity: the floor bounds the range; it does not reject everything."""
    _use_policy(monkeypatch)
    result = pwd_module.validate_password("Abcdefghijk1!")
    assert result.valid is True
    assert result.issues == []


def test_higher_configured_minimum_still_wins(monkeypatch):
    """The floor is a floor, not a replacement for a stricter operator policy."""
    _use_policy(monkeypatch, min_length=20)
    result = pwd_module.validate_password("Abcdefghijk1!")  # 13 characters
    assert result.valid is False
    assert any("at least 20" in issue for issue in result.issues)


def test_absolute_minimum_constant_is_pinned():
    """Pin the constant so a future edit cannot silently lower the floor."""
    assert pwd_module._ABSOLUTE_MIN_PASSWORD_LENGTH == 12
