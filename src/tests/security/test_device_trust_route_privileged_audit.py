"""Device trust/untrust mutations must leave an audit row with the server
authenticated actor and the device that was changed.

The POST /devices/trust and POST /devices/untrust handlers changed 2FA-skip
state through the core helper but never reached the shared audit sink. The
core auth audit row carries the user id but no device identifier, so an
investigator could not tell which device was trusted or untrusted. Each
successful mutation now emits a ``log_admin_mutation`` row with the token
authenticated actor and the device fingerprint; a refused mutation emits none.

Run with::

    pytest -n 0 -q src/tests/security/test_device_trust_route_privileged_audit.py
"""

import asyncio
import inspect

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.auth import devices as routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = pytest.mark.unit

FP = "fp-audit-12345678"


def _user():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID("100"),
        user_id=SnowflakeID("100"),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _Auth:
    def __init__(self, ok=True):
        self.ok = ok
        self.mutations = []

    def trust_device(self, user_id, fingerprint):
        self.mutations.append(("trust", user_id, fingerprint))
        return self.ok

    def untrust_device(self, user_id, fingerprint):
        self.mutations.append(("untrust", user_id, fingerprint))
        return self.ok

    def verify_user_password(self, user_id, password):
        # Step-up gate (pinned in test_user_credential_session_stepup.py).
        return True


@pytest.mark.parametrize(
    "handler,action",
    [
        ("trust_device", "security.device.trust"),
        ("untrust_device", "security.device.untrust"),
    ],
)
def test_device_trust_mutation_is_audited_with_actor_and_device(
    monkeypatch, handler, action
):
    seen = []
    monkeypatch.setattr(
        routes,
        "log_admin_mutation",
        lambda *args, **kwargs: seen.append((args, kwargs)) or True,
    )
    auth = _Auth()
    monkeypatch.setattr(routes.api, "get_auth", lambda: auth)

    _call(
        getattr(routes, handler),
        body=routes.TrustDeviceRequest(fingerprint=FP, confirm_password="pw"),
        current_user=_user(),
        request=None,
    )

    assert auth.mutations == [(handler.split("_")[0], "100", FP)]
    assert len(seen) == 1, "successful device mutation must reach the audit sink"
    args, kwargs = seen[0]
    assert args[0] is None  # request passed through
    assert args[1] == 100  # server-authenticated actor (int)
    assert args[2] == action
    assert args[3] == "device"
    assert kwargs["details"] == {"fingerprint": FP}


@pytest.mark.parametrize("handler", ["trust_device", "untrust_device"])
def test_refused_device_mutation_is_not_audited(monkeypatch, handler):
    seen = []
    monkeypatch.setattr(
        routes,
        "log_admin_mutation",
        lambda *args, **kwargs: seen.append((args, kwargs)) or True,
    )
    monkeypatch.setattr(routes.api, "get_auth", lambda: _Auth(ok=False))

    with pytest.raises(Exception) as exc:
        _call(
            getattr(routes, handler),
            body=routes.TrustDeviceRequest(fingerprint=FP, confirm_password="pw"),
            current_user=_user(),
            request=None,
        )
    assert getattr(exc.value, "status_code", None) == 404
    assert seen == [], "a refused mutation must not be recorded as a success"
