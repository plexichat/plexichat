"""SEC-ZB271: a client ``age_verified`` flag must not defeat the global age gate.

``authentication.accounts.age_gate_enabled`` is the instance-wide gate that
requires a real age/DOB on registration.  The REST register route used to
turn a caller-supplied ``age_verified: true`` into a fabricated age equal to
the configured minimum, so any anonymous caller could self-certify through
the gate without providing an age or a date of birth.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import utils.config as config


def _register_captured_age(age_verified):
    """Call the register route directly and return the age it forwarded."""
    from fastapi import Request
    from fastapi.responses import Response

    import src.api as api
    from src.api.schemas.auth import RegisterRequest
    from src.api.routes.auth import register as reg_mod

    captured = {}

    fake_user = SimpleNamespace(
        id=123,
        username="seczb271",
        email="seczb271@example.com",
        avatar_url=None,
        created_at=0,
        email_verified=False,
        totp_enabled=False,
        age_verified=False,
        badges=[],
        deletion_status="active",
        deletion_at=None,
    )

    class _SessResult:
        token = "tok"
        session = None

    fake_auth = MagicMock()
    fake_auth.register.side_effect = lambda **kw: (captured.update(kw), fake_user)[1]
    fake_auth.create_session_for_user.side_effect = lambda **kw: _SessResult()

    orig_auth = api.get_auth
    orig_features = api.get_features
    api.get_auth = lambda: fake_auth
    api.get_features = lambda: None

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/register",
        "headers": [],
        "client": ("127.0.0.1", 50000),
    }
    request = Request(scope)
    body = RegisterRequest(
        username="seczb271",
        email="seczb271@example.com",
        password="TestPass123!",
        age_verified=age_verified,
    )
    try:
        reg_mod.register(request, Response(), body)
    finally:
        api.get_auth = orig_auth
        api.get_features = orig_features
    return captured.get("age")


def test_age_verified_flag_cannot_fabricate_age_when_global_gate_enabled():
    """With the global gate on, age_verified must not synthesise a passing age."""
    old = config.get("authentication", {})
    new = old.copy()
    new["accounts"] = old.get("accounts", {}).copy()
    new["accounts"]["age_gate_enabled"] = True
    new["accounts"]["minimum_age"] = 13
    new["accounts"]["age_verification_type"] = "boolean"
    config.set("authentication", new)
    try:
        forwarded_age = _register_captured_age(age_verified=True)
    finally:
        config.set("authentication", old)

    assert forwarded_age is None, (
        "client-supplied age_verified=true fabricated age=%r and walked "
        "through the globally enabled age gate" % forwarded_age
    )
