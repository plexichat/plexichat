"""SEC-93: Meilisearch host error paths must not echo URL-embedded credentials.

``search.meilisearch.host`` is an operator-supplied URL. When the SSRF gate
rejected it, the indexer logged ``host`` verbatim with ``%r`` and the
invalid-URL exception embedded the full URL. A password embedded in the URL
userinfo (``http://user:PASSWORD@localhost:7700``) therefore reached
``latest.log`` and ``SearchBackendError`` messages. The shared log filter's
keyword/email passes do NOT redact a password before a single-label host such
as ``localhost``/``redis``/``valkey``, so the leak survived sanitization.

Both messages now go through the shared ``redact_url`` helper. These canary
tests fail before the fix (raw canary present) and pass after.
"""

import uuid

import pytest

import utils.logger as logger_mod
from src.core.search.exceptions import SearchBackendError
from src.core.search.indexer import meilisearch as ms_mod
from src.core.search.indexer.meilisearch import MeilisearchIndexer

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_MEILI_SECRET_" + uuid.uuid4().hex


def test_construction_failure_log_redacts_embedded_password(monkeypatch):
    """The SSRF-rejection log line must not carry the raw URL password."""
    monkeypatch.delenv("PLEXICHAT_SELF_TEST", raising=False)
    captured = []

    def _capture(msg, *args, **kwargs):
        captured.append(msg % args if args else str(msg))

    monkeypatch.setattr(logger_mod, "critical", _capture)

    host = f"http://svc:{CANARY}@localhost:7700"
    with pytest.raises(Exception):
        MeilisearchIndexer(host=host)  # http_client=None -> SSRF gate runs

    rendered = "\n".join(captured)
    # Non-vacuous: the rejection really was logged through this call site.
    assert captured, "expected a critical SSRF-rejection log line"
    assert "failed SSRF validation" in rendered, rendered
    # The redacted host survives, but the credential is gone.
    assert "http://localhost:7700" in rendered, rendered
    assert CANARY not in rendered, "raw host password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered


def test_invalid_url_error_redacts_embedded_password():
    """The invalid-URL exception message must not carry the raw password."""
    url = f"ftp://svc:{CANARY}@localhost"
    with pytest.raises(SearchBackendError) as exc:
        MeilisearchIndexer._validate_http_url(url)
    message = str(exc.value)
    assert "ftp://localhost" in message, message
    assert CANARY not in message, "raw password echoed in error: " + message
    assert "svc:" not in message, "userinfo echoed in error: " + message
