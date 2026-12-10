"""Regression: the media proxy core must not log a credential-bearing URL.

``ExternalProxy.get_content`` accepts an arbitrary caller-supplied URL (the
``/media/proxy?url=`` route forwards it verbatim) and, when a cached blob can
no longer be read from storage, wrote that URL into a WARNING record. Such a
URL routinely is a signed URL whose query string carries a bearer secret
(``?sig=...&token=...``, ``?X-Amz-Signature=...``). The route-level failure
handlers already route the URL through the shared ``redact_url`` sink; this
inner cache-read fallback did not, so the signed URL reached every log sink.

The canary uses a ``jwt`` query key on purpose: it is not one of the keys the
log sink's sanitizer masks, so the assertion cannot pass because of a second
redaction layer -- it proves this call site redacted the URL itself.

Before the fix this test FAILS (the canary appears in the logged call args).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.media.exceptions import StorageReadError
from src.core.media.security import proxy as proxy_mod
from src.core.media.security.proxy import ExternalProxy

pytestmark = [pytest.mark.security, pytest.mark.media, pytest.mark.unit]

CANARY = "CANARY_PROXY_CACHE_URL_7c1f9a2e"
SECRET_URL = f"https://media.example.test/signed/a.png?jwt={CANARY}&exp=1"


def _proxy(storage_retrieve_side_effect):
    """A bare ExternalProxy with only the collaborators get_content touches."""
    proxy = ExternalProxy.__new__(ExternalProxy)

    proxy._content_cache = MagicMock()
    proxy._content_cache.get.return_value = None

    proxy._url_validator = MagicMock()
    proxy._url_validator.validate_url_for_request.return_value = (
        "media.example.test",
        "93.184.216.34",
    )

    proxied = SimpleNamespace(
        storage_path="blob/1",
        cache_control="",
        remaining_ttl=None,
        content_type="image/png",
    )
    proxy._fetch_validated = MagicMock(return_value=proxied)

    proxy._storage = MagicMock()
    proxy._storage.retrieve.side_effect = storage_retrieve_side_effect

    proxy.invalidate = MagicMock(return_value=True)
    return proxy


def test_cache_read_failure_log_redacts_source_url():
    proxy = _proxy([StorageReadError("disk unreadable"), b"image-bytes"])

    with patch.object(proxy_mod.logger, "warning") as log_warning:
        data, content_type = proxy.get_content(SECRET_URL)

    # The failure is still a miss-and-refetch, not a client-visible error.
    assert data == b"image-bytes"
    assert content_type == "image/png"
    assert proxy.invalidate.call_args_list == [((SECRET_URL,), {})]

    logged = " ".join(str(call) for call in log_warning.call_args_list)
    assert CANARY not in logged, f"signed URL secret reached the log: {logged}"
    assert "jwt=" not in logged, logged
    # Keep the diagnostic value: which endpoint failed and why.
    assert "proxy cache read failed" in logged, logged
    assert "media.example.test" in logged, logged
    assert "/signed/a.png" in logged, logged
    assert "disk unreadable" in logged, logged
