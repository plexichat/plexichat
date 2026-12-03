"""Regression: OAuth allow-list rejections must not log a secret-bearing URL.

Both the login-initiation and callback rejection paths used to interpolate the
caller-supplied ``redirect_uri`` verbatim into a WARNING. It is a full URL and
can carry HTTP userinfo (``user:password@host``) and token-bearing query
parameters; persisting it writes live credentials to the log sink (CWE-532).
The rejection diagnostic now goes through the shared ``redact_url`` helper.

Before the fix these tests FAIL (the canary appears in the logged call).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.schemas.auth import OAuthCallbackRequest

pytestmark = [pytest.mark.auth, pytest.mark.unit]

SECRET = "CANARY_OAUTH_REDIRECT_SECRET_9f8e7d1234"
# Login-init takes a plain string query parameter: no schema strips the
# userinfo or the query. ``jwt`` is not one of the sink sanitizer's masked
# query keys, so this value used to survive verbatim into the log.
BAD_REDIRECT = f"https://alice:{SECRET}@evil.example.test/cb?jwt={SECRET}"


def _config_patch():
    def get(key, default=None):
        if key == "oauth":
            return {"google": {"client_id": "id", "client_secret": "secret"}}
        return default

    return patch.object(oauth_mod.config_util, "get", side_effect=get)


def _logged_text(log_mock):
    return " ".join(
        str(part)
        for call in log_mock.call_args_list
        for part in (call.args, call.kwargs)
    )


@pytest.mark.asyncio
async def test_oauth_login_init_rejection_redacts_redirect_uri():
    with patch.object(oauth_mod.logger, "warning") as log_warning, _config_patch():
        with pytest.raises(HTTPException) as exc:
            await oauth_mod.oauth_login_init(
                SimpleNamespace(cookies={}), MagicMock(), "google", BAD_REDIRECT
            )

    assert exc.value.status_code == 400
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "OAuth login rejected" in logged, logged
    assert "not on the allow-list" in logged, logged


@pytest.mark.asyncio
async def test_oauth_callback_rejection_redacts_redirect_uri():
    # model_construct keeps the raw query value (Pydantic's HttpUrl preserves
    # query params but refuses embedded userinfo, which the init route above
    # already covers).
    body = OAuthCallbackRequest.model_construct(
        code="c",
        state="s",
        redirect_uri=f"https://evil.example.test/cb?jwt={SECRET}",
    )
    with (
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=False),
        patch.object(oauth_mod.logger, "warning") as log_warning,
    ):
        with pytest.raises(HTTPException) as exc:
            await oauth_mod.oauth_callback(
                SimpleNamespace(cookies={}), MagicMock(), "google", body
            )

    assert exc.value.status_code == 400
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "OAuth callback rejected" in logged, logged
