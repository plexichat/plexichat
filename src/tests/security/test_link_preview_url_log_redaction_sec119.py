"""SEC-119: link-preview URL logs must not echo URL userinfo.

``LinkPreviewService.generate_preview`` accepts an arbitrary caller-supplied
URL.  The SSRF gate screens only the hostname, so a URL that embeds HTTP
userinfo (``user:secret@host``) still passed validation and was written
verbatim into DEBUG records (resolution-cache hit, persistent-cache hit and
successful generation).  The shared log filter's keyword/email passes do not
redact a secret placed before a single-label host, so the credential survived
sanitization.  All three messages now route through ``redact_url``.

These canary tests FAIL before the fix (raw canary present in the logged
call) and pass after.
"""

import uuid
from unittest.mock import Mock, patch

import pytest

import utils.logger as logger_mod
from src.core.embeds.link_preview import LinkPreviewService, PreviewMetadata

pytestmark = [pytest.mark.security, pytest.mark.embeds, pytest.mark.unit]

CANARY = "CANARY_SEC119_LINK_PREVIEW_SECRET_" + uuid.uuid4().hex
# Single-label host: the log sanitizer's keyword/email passes do not mask a
# credential that sits before a dotless hostname.
BAD_URL = f"http://svc:{CANARY}@sec119host/p"
SAFE_URL = "http://sec119host/p"


def _service():
    svc = LinkPreviewService(db=Mock())
    svc._url_validator.validate_url_for_request = Mock(
        return_value=("sec119host", "93.184.216.34")
    )
    svc._consume_rate_limit = Mock(return_value=True)
    # Let _resolve_preview run for real: the "Generated preview for" DEBUG
    # record lives there. Stub only its expensive/persistent dependencies.
    svc._fetch_with_redirects = Mock(
        return_value=(b"<html></html>", SAFE_URL, "text/html")
    )
    svc._parse_metadata = Mock(
        return_value=PreviewMetadata(url=SAFE_URL, title="t")
    )
    svc._config["proxy_images"] = False
    svc._get_cached_preview = Mock(return_value=None)
    svc._cache_preview = Mock()
    return svc


def _logged_text(log_mock):
    return " ".join(
        str(part)
        for call in log_mock.call_args_list
        for part in (call.args, call.kwargs)
    )


def test_generated_preview_log_redacts_userinfo():
    svc = _service()
    with patch.object(logger_mod, "debug") as log_debug:
        svc.generate_preview(user_id=1, url=BAD_URL)
    logged = _logged_text(log_debug)
    assert "Generated preview for" in logged, logged
    assert CANARY not in logged, "raw userinfo leaked into log: " + logged
    assert SAFE_URL in logged, logged
    assert "svc:" not in logged, logged


def test_resolution_cache_hit_log_redacts_userinfo():
    svc = _service()
    svc._resolution_cache.put(
        svc._normalize_url(BAD_URL), PreviewMetadata(url=SAFE_URL), None
    )
    with patch.object(logger_mod, "debug") as log_debug:
        svc.generate_preview(user_id=1, url=BAD_URL)
    logged = _logged_text(log_debug)
    assert "Resolution cache hit for URL preview" in logged, logged
    assert CANARY not in logged, "raw userinfo leaked into log: " + logged
    assert SAFE_URL in logged, logged
