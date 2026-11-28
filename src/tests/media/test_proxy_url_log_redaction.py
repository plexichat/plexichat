"""Regression: media proxy failure logs must not leak signed-URL secrets.

The proxy route used to interpolate the full caller-supplied ``url`` into all
three failure log lines. A URL carrying ``?sig=...&token=...`` therefore wrote
the signed-URL secrets verbatim to every log sink. These tests drive each of
the three error handlers and assert the shared ``redact_url()`` form (scheme,
host, path) is logged instead, while keeping the useful debugging context.
"""

import uuid
from unittest.mock import Mock, patch

import pytest

from src.core.media.exceptions import MediaError, ProxyError, ProxyFetchError
from src.utils import encryption

SECRET_URL = "https://media.example.test/signed/a.png?sig=SECRET&token=SECRET"


def _register_and_login(auth_manager, label="user"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@example.com"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return result.token, user


@pytest.mark.parametrize(
    "exc, expected_log",
    [
        (ProxyFetchError("upstream refused"), "Proxy fetch failed"),
        (ProxyError("upstream refused"), "Proxy error"),
        (RuntimeError("upstream refused"), "Unexpected error proxying"),
    ],
)
def test_proxy_failure_log_redacts_signed_url_secrets(
    test_client, auth_manager, exc, expected_log
):
    token, _ = _register_and_login(auth_manager)
    media_mod = Mock()
    media_mod.get_proxied_content = Mock(side_effect=exc)

    with patch("src.api.routes.media.api.get_media", return_value=media_mod):
        with patch("utils.logger.warning") as warn, patch("utils.logger.error") as err:
            resp = test_client.get(
                "/api/v1/media/proxy",
                params={"url": SECRET_URL},
                headers={"Authorization": f"Bearer {token}"},
            )

    rendered = "\n".join(
        str(call) for mock in (warn, err) for call in mock.call_args_list
    )
    assert resp.status_code in (400, 500)
    lines = [line for line in rendered.splitlines() if expected_log in line]
    assert lines, f"expected a '{expected_log}' log line; captured: {rendered!r}"
    line = lines[0]
    assert "SECRET" not in line
    assert "sig=" not in line
    assert "token=" not in line
    assert "media.example.test" in line
    assert "/signed/a.png" in line
    assert "upstream refused" in line
