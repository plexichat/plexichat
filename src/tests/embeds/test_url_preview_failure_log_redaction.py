"""Regression: URL-preview scrape failure logs must not leak secret URLs.

``parse_url_metadata`` accepts a caller-supplied URL and used to interpolate it
verbatim into WARNING records on scrape / sanitization failure. A full URL can
carry HTTP userinfo (``user:password@host``) and token-bearing query parameters;
persisting it writes live credentials to the log sink (CWE-532). Every failure
log now routes the URL through the shared ``redact_url`` sink.

Before the fix these tests FAIL (the canary appears in the logged call).
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.embeds.exceptions import InvalidUrlError
from src.core.embeds.manager import url_preview as url_preview_mod

pytestmark = [pytest.mark.security, pytest.mark.embeds, pytest.mark.unit]

SECRET = "CANARY_URL_PREVIEW_SCRAPE_SECRET_5d2a1c9f74"
# ``jwt`` is not one of the log sink's masked query keys, so this value used to
# survive verbatim into the log. validate_url rejects credentials before the
# scrape, so the token-bearing query is the reachable leak for this API.
BAD_URL = f"https://evil.example.test/a.png?jwt={SECRET}"
SAFE_URL = "https://evil.example.test/a.png"


def _logged_text(log_mock):
    return " ".join(
        str(part)
        for call in log_mock.call_args_list
        for part in (call.args, call.kwargs)
    )


def _manager(scrape):
    """Minimal mixin host: only the scrape seam parse_url_metadata needs."""
    return SimpleNamespace(_scrape_url_metadata=scrape)


def _parse(mgr):
    return url_preview_mod.EmbedURLPreviewMixin.parse_url_metadata(
        mgr, BAD_URL, user_id=1
    )


def test_scrape_failure_log_redacts_caller_url():
    def boom(user_id, url):
        raise RuntimeError("scrape failed")

    with patch.object(url_preview_mod.logger, "warning") as log_warning:
        result = _parse(_manager(boom))

    assert result["valid"] is False
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "jwt=" not in logged, logged
    assert "Failed to parse URL metadata for" in logged, logged
    assert SAFE_URL in logged, logged


def test_unsafe_image_failure_log_redacts_caller_url():
    def scrape(user_id, url):
        return {"image": BAD_URL}

    def fake_validate(value, field_name="url"):
        if field_name == "image.url":
            raise InvalidUrlError("unsafe image", str(value))
        return value

    with (
        patch("src.core.embeds.validator.validate_url", side_effect=fake_validate),
        patch.object(url_preview_mod.logger, "warning") as log_warning,
    ):
        result = _parse(_manager(scrape))

    assert result["valid"] is True
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "Dropped unsafe preview image for" in logged, logged
    assert SAFE_URL in logged, logged


def test_unsanitizable_field_failure_log_redacts_caller_url():
    def scrape(user_id, url):
        return {"title": "anything"}

    with (
        patch(
            "src.core.embeds.validator.sanitize_content",
            side_effect=ValueError("bad field"),
        ),
        patch.object(url_preview_mod.logger, "warning") as log_warning,
    ):
        result = _parse(_manager(scrape))

    assert result["valid"] is True
    logged = _logged_text(log_warning)
    assert SECRET not in logged, logged
    assert "Dropped unsanitizable preview field" in logged, logged
    assert SAFE_URL in logged, logged
