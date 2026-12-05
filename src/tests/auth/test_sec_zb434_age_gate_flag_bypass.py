"""SEC-ZB434: a client age flag must not defeat the instance-wide age gate.

The REST register route used to turn a caller-supplied ``age_verified: true``
into a fabricated age equal to the configured minimum, letting any anonymous
caller self-certify past ``authentication.accounts.age_gate_enabled`` without
providing a real age or date of birth.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import utils.config as config


def _forwarded_age(age_verified, age=None):
    """Call the register route directly and return the age it forwarded."""
    from fastapi import Request
    from fastapi.responses import Response

    import src.api as api
    from src.api.routes.auth import register as reg_mod
    from src.api.schemas.auth import RegisterRequest

    captured = {}

    fake_user = SimpleNamespace(
        id=123,
        username="seczb434",
        email="seczb434@example.com",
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

    orig_auth, orig_features = api.get_auth, api.get_features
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
        username="seczb434",
        email="seczb434@example.com",
        password="TestPass123!",
        age=age,
        age_verified=age_verified,
    )
    try:
        reg_mod.register(request, Response(), body)
    finally:
        api.get_auth, api.get_features = orig_auth, orig_features
    return captured.get("age")


def _with_accounts(patch):
    """Install a patched authentication config, returning the original."""
    old = config.get("authentication", {})
    new = dict(old)
    accounts = dict(old.get("accounts", {}) or {})
    patch(accounts)
    new["accounts"] = accounts
    config.set("authentication", new)
    return old


def test_age_flag_cannot_fabricate_age_when_gate_enabled():
    old = _with_accounts(
        lambda a: a.update(
            age_gate_enabled=True, minimum_age=13, age_verification_type="boolean"
        )
    )
    try:
        forwarded = _forwarded_age(age_verified=True)
    finally:
        config.set("authentication", old)
    assert forwarded is None, f"client age flag fabricated age={forwarded!r}"


def test_age_flag_fail_closed_when_gate_state_unknown():
    old = _with_accounts(lambda a: a.pop("age_gate_enabled", None))
    try:
        forwarded = _forwarded_age(age_verified=True)
    finally:
        config.set("authentication", old)
    assert forwarded is None, f"unknown gate state fabricated age={forwarded!r}"


def test_real_age_is_still_forwarded():
    old = _with_accounts(lambda a: a.update(age_gate_enabled=True, minimum_age=13))
    try:
        forwarded = _forwarded_age(age_verified=True, age=20)
    finally:
        config.set("authentication", old)
    assert forwarded == 20, f"explicit age was not forwarded: {forwarded!r}"
