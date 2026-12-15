"""A successful admin login must refund the SAME per-IP bucket it charged.

``_check_rate_limit`` charges ``admin_login:<principal>`` and
``authenticate_admin`` resets that bucket once the password phase succeeds.
The two keys used to be built by different expressions: the charge applied
``canonical_rate_limit_ip`` on top of ``_admin_login_principal`` while the
reset used only the latter. For a missing/malformed source the charge key is
``admin_login:unknown`` but the reset key was ``admin_login:invalid-ip``, so a
successful login never cleared the bucket it had just spent. After the
5-attempt budget was exhausted, every no-IP admin login stayed refused for the
whole lockout window even with the correct password.

Non-vacuity: on the unfixed tree the captured charge and reset keys differ
(``unknown`` vs ``invalid-ip``) and the assertion below fails.
"""

from __future__ import annotations

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin

_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"


class _FakeDB:
    def __init__(self, row):
        self.row = row

    def fetch_one(self, sql, params=()):
        # The live-owner gate in create_session also queries auth_users; this
        # double only models the admin_users lookup.
        if "auth_users" in sql:
            return None
        return self.row if "FROM admin_users" in sql else None

    def execute(self, sql, params=()):
        return None


def _manager():
    class Manager(AuthenticationMixin):
        def __init__(self, db):
            self._db = db

    return Manager(
        _FakeDB(
            {
                "id": 42,
                "password_hash": _ARGON2,
                "totp_enabled": 0,
                "must_setup_otp": 0,
            }
        )
    )


def _prepare(monkeypatch):
    monkeypatch.setattr(
        mixin.config,
        "get",
        lambda key, default=None: (
            {
                "require_otp": False,
                "rate_limit": {
                    "max_attempts": 5,
                    "window_seconds": 300,
                    "lockout_seconds": 900,
                },
            }
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(encryption, "verify_password", lambda password, h: True)


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("source", ["unknown", "", None, "not-an-ip"])
def test_successful_login_resets_the_same_per_ip_bucket_it_charged(monkeypatch, source):
    _prepare(monkeypatch)
    charged: list[str] = []
    reset: list[str] = []

    def fake_check_rate_limit(key, limit, window_seconds):
        charged.append(key)
        return True, limit

    def fake_reset_rate_limit(key):
        reset.append(key)
        return True

    monkeypatch.setattr(database, "check_rate_limit", fake_check_rate_limit)
    monkeypatch.setattr(database, "reset_rate_limit", fake_reset_rate_limit)

    result = _manager().authenticate_admin("admin", "the-right-password", source)

    assert result.success is True
    per_ip_charge = [k for k in charged if k.startswith("admin_login:")]
    per_ip_reset = [k for k in reset if k.startswith("admin_login:")]
    # An unusable source shares the one bounded sentinel bucket.
    assert per_ip_charge == ["admin_login:unknown"]
    assert per_ip_reset == per_ip_charge, (
        "successful admin login reset a different per-IP bucket than the one "
        f"it charged (charged={per_ip_charge}, reset={per_ip_reset})"
    )
