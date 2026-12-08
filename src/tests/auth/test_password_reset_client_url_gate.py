"""Regression: configured password-reset client URL must clear the shared gate.

``authentication.reset_password.client_url`` is operator config that becomes
the origin of the password-reset link carrying a live token and is delivered to
the requester. Before the fix the value was concatenated verbatim, so a value
with embedded credentials (``https://user:pass@client.example``), a non-http(s)
scheme, a backslash in the authority or control characters was emitted in the
credential-bearing reply without the shared URL shape gate.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth._lazy import _get_auth_manager
from src.core.auth.managers import password as password_mod

pytestmark = pytest.mark.unit

SAFE = "https://client.example"
BAD = (
    "https://user:pass@client.example",  # credential-bearing config
    "javascript:alert(1)",  # non-http scheme
    "data:text/html,x",  # non-http scheme
    r"https://client.example\@169.254.169.254/",  # parser differential
    "https://client.example/\nInjected: 1",  # control character
)


class _CapturingSender:
    def __init__(self):
        self.bodies = []

    def send(self, email, subject, body):
        self.bodies.append(body)
        return True


def _config_get(client_url):
    import utils.config as real_config

    real_get = real_config.get

    def get(key, default=None):
        if key == "authentication":
            return {
                "reset_password": {
                    "client_url": client_url,
                    "path": "/reset-password",
                }
            }
        return real_get(key, default)

    return patch("utils.config.get", side_effect=get)


def _user(auth_manager, prefix):
    name = f"{prefix}_{uuid.uuid4().hex[:10]}"
    email = f"{name}@example.com"
    auth_manager.register(name, email, "TestPass123!")
    return email


def test_valid_client_url_accepted_verbatim():
    assert (
        password_mod._validated_reset_client_url(
            {"client_url": "https://client.example/"}
        )
        == SAFE
    )


def test_empty_client_url_keeps_relative_fallback():
    assert password_mod._validated_reset_client_url({}) == ""
    assert password_mod._validated_reset_client_url({"client_url": "   "}) == ""


@pytest.mark.parametrize("url", BAD)
def test_unsafe_client_url_rejected(url):
    with pytest.raises(ValueError):
        password_mod._validated_reset_client_url({"client_url": url})


def test_reset_link_uses_configured_origin(db, auth_manager):
    email = _user(auth_manager, "n53ok")
    sender = _CapturingSender()
    _get_auth_manager().get_instance().email_sender = sender
    with _config_get(SAFE):
        assert auth_manager.request_password_reset(email) is True
    assert len(sender.bodies) == 1
    body = sender.bodies[0]
    # The credential is delivered in the URL fragment: a fragment is never
    # sent to the web server, so it cannot reach access/proxy logs, Referer
    # headers or shared caches. The shipped client reads location.hash only.
    assert f"{SAFE}/reset-password#token=" in body
    assert f"{SAFE}/reset-password?token=" not in body
    assert "user:pass" not in body


def test_reset_link_without_client_url_keeps_fragment(db, auth_manager):
    email = _user(auth_manager, "n53rel")
    sender = _CapturingSender()
    _get_auth_manager().get_instance().email_sender = sender
    with _config_get(""):
        assert auth_manager.request_password_reset(email) is True
    assert len(sender.bodies) == 1
    assert "/reset-password#token=" in sender.bodies[0]
    assert "/reset-password?token=" not in sender.bodies[0]


@pytest.mark.parametrize("url", BAD)
def test_unsafe_client_url_never_emitted(db, auth_manager, url):
    email = _user(auth_manager, "n53bad")
    sender = _CapturingSender()
    _get_auth_manager().get_instance().email_sender = sender
    with _config_get(url):
        with pytest.raises(ValueError):
            auth_manager.request_password_reset(email)
    assert sender.bodies == []
