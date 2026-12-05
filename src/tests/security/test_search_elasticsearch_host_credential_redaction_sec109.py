"""SEC-109: Elasticsearch host error paths must not echo URL credentials.

``ElasticsearchIndexer`` consumes an operator-supplied ``hosts`` list. When the
SSRF gate rejected a host, the indexer logged the whole list verbatim with
``%r`` and the invalid-URL exception embedded the full URL. A password in the
URL userinfo (``http://svc:PASSWORD@localhost:9200``) therefore reached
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
from src.core.search.indexer.elasticsearch import ElasticsearchIndexer

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_ELASTICSEARCH_SECRET_" + uuid.uuid4().hex


def test_construction_failure_log_redacts_embedded_password(monkeypatch):
    """The SSRF-rejection log line must not carry the raw host password."""
    monkeypatch.delenv("PLEXICHAT_SELF_TEST", raising=False)
    captured = []

    def _capture(msg, *args, **kwargs):
        captured.append(msg % args if args else str(msg))

    monkeypatch.setattr(logger_mod, "critical", _capture)

    host = f"http://svc:{CANARY}@localhost:9200"
    with pytest.raises(Exception):
        ElasticsearchIndexer(hosts=[host])  # http_client=None -> SSRF gate runs

    rendered = "\n".join(captured)
    assert captured, "expected a critical SSRF-rejection log line"
    assert "failed SSRF validation" in rendered, rendered
    assert "http://localhost:9200" in rendered, rendered
    assert CANARY not in rendered, "raw host password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered


def test_invalid_url_error_redacts_embedded_password():
    """The invalid-URL exception message must not carry the raw password."""
    url = f"ftp://svc:{CANARY}@localhost"
    with pytest.raises(SearchBackendError) as exc:
        ElasticsearchIndexer._validate_http_url(url)
    message = str(exc.value)
    assert "ftp://localhost" in message, message
    assert CANARY not in message, "raw password echoed in error: " + message
    assert "svc:" not in message, "userinfo echoed in error: " + message
