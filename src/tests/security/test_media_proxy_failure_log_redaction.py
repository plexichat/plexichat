"""Regression: media proxy delivery failure logs must not leak secret URLs.

The ``/media/proxy`` failure handlers interpolated the caller-supplied URL
verbatim into WARNING/ERROR records. A full URL can carry HTTP userinfo
(``user:password@host``) and token-bearing query parameters; persisting it
writes live credentials to the log sink (CWE-532). Every failure log now goes
through the shared ``redact_url`` helper.

Before the fix these tests FAIL (the canary appears in the logged call).
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest
from fastapi import HTTPException

from src.api.routes import media as media_mod
from src.core.media.exceptions import ProxyError, ProxyFetchError

pytestmark = [pytest.mark.security, pytest.mark.media, pytest.mark.unit]

SECRET = "CANARY_MEDIA_PROXY_URL_SECRET_7c1bd9348e"
# userinfo plus a token-bearing query string; ``jwt`` is not one of the sink
# sanitizer's masked keys, so this used to survive verbatim into the log.
BAD_URL = f"https://alice:{SECRET}@evil.example.test/a.png?jwt={SECRET}"


def _user():
    return SimpleNamespace(user_id=42)


def _logged_text(log_mock):
    return " ".join(
        str(part)
        for call in log_mock.call_args_list
        for part in (call.args, call.kwargs)
    )


async def _call_with_failure(exc):
    media = Mock()
    media.get_proxied_content = Mock(side_effect=exc)
    with (
        patch.object(media_mod, "_is_allowed_proxy_url", return_value=True),
        patch.object(media_mod, "_proxy_rate_limit_params", return_value=(10000, 60)),
        patch("src.core.database.cache.check_rate_limit", return_value=(True, 9999)),
        patch.object(media_mod, "api") as api_mock,
        patch.object(
            media_mod,
            "run_in_threadpool",
            new_callable=AsyncMock,
            side_effect=exc,
        ),
    ):
        api_mock.get_media.return_value = media
        return await media_mod.get_proxied_content(BAD_URL, user=_user())


@pytest.mark.asyncio
async def test_proxy_fetch_failure_log_redacts_url():
    with patch.object(media_mod.logger, "warning") as log_warning:
        with pytest.raises(HTTPException) as exc:
            await _call_with_failure(
                ProxyFetchError("upstream refused", "https://x.test/a.png")
            )
    assert exc.value.status_code == 400
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "Proxy fetch failed for" in logged, logged


@pytest.mark.asyncio
async def test_proxy_error_log_redacts_url():
    with patch.object(media_mod.logger, "warning") as log_warning:
        with pytest.raises(HTTPException) as exc:
            await _call_with_failure(ProxyError("upstream down"))
    assert exc.value.status_code == 400
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "Proxy error for" in logged, logged


@pytest.mark.asyncio
async def test_proxy_unexpected_error_log_redacts_url():
    with patch.object(media_mod.logger, "error") as log_error:
        with pytest.raises(HTTPException) as exc:
            await _call_with_failure(RuntimeError("boom"))
    assert exc.value.status_code == 500
    logged = _logged_text(log_error)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "Unexpected error proxying" in logged, logged
