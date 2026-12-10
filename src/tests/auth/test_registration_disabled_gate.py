"""The documented ``allow_registration`` switch must gate public sign-ups.

``authentication.accounts.allow_registration`` is the config key operators are
told to flip for private/enterprise deployments (``docs/deployment/
configuration/config-authentication.md``: "set it to false and use invites or
SSO"). It was declared in the defaults but never consumed, so ``POST
/auth/register`` kept accepting anonymous password registrations on an
instance the operator believed closed.
"""

import copy

from fastapi import status


def _force_allow_registration(monkeypatch, allowed: bool) -> None:
    """Override only ``authentication.accounts.allow_registration`` in config."""
    from src.api.routes.auth import register as register_mod

    real_get = register_mod.config_util.get

    def fake_get(key, default=None):
        value = real_get(key, default)
        if key == "authentication" and isinstance(value, dict):
            value = copy.deepcopy(value)
            accounts = value.setdefault("accounts", {})
            if isinstance(accounts, dict):
                accounts["allow_registration"] = allowed
        return value

    monkeypatch.setattr(register_mod.config_util, "get", fake_get)


def _register(client, username: str):
    return client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "TestPass123!",
        },
    )


def test_register_denied_when_allow_registration_is_false(test_client, monkeypatch):
    _force_allow_registration(monkeypatch, False)

    response = _register(test_client, "closed_gate_user")

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json()["error"]["code"] == 403


def test_register_allowed_when_allow_registration_is_true(test_client, monkeypatch):
    _force_allow_registration(monkeypatch, True)

    response = _register(test_client, "open_gate_user")

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["user"]["username"] == "open_gate_user"
