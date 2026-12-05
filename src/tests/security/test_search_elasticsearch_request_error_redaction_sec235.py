"""SEC-235 canary: Elasticsearch request errors must not echo URL credentials.

``ElasticsearchIndexer._request`` embedded ``str(exc)`` from the pinned URL
opener straight into a ``SearchBackendError`` that callers log and diagnostics
surface. The opener's invalid-port error carries the full request URL,
including ``user:password@`` userinfo, so the credential landed in the
exception text. Sibling paths in the same class already route host text through
``redact_url``/``redact_secrets``; the request-error path did not.

The canary uses a fresh random secret per run and fails on the unfixed tree.
"""

import uuid

import pytest

from src.core.search.exceptions import SearchBackendError
from src.core.search.indexer.elasticsearch import ElasticsearchIndexer
from src.utils.security import URLValidator

pytestmark = [pytest.mark.security, pytest.mark.unit]

_CANARY = "SEC235Canary" + uuid.uuid4().hex


def _indexer(host):
    idx = ElasticsearchIndexer.__new__(ElasticsearchIndexer)
    idx._hosts = [host]
    idx._http_client = None
    return idx


def test_request_error_redacts_url_userinfo(monkeypatch):
    """A real pinned_urlopen invalid-port error must not leak the password."""
    host = f"http://svc:{_CANARY}@es.internal:notaport"
    # Skip DNS/SSRF resolution so the real opener reaches its port parse and
    # raises the credential-bearing ValueError.
    monkeypatch.setattr(
        URLValidator,
        "validate_url_for_request",
        lambda self, url: ("es.internal", "203.0.113.9"),
    )

    with pytest.raises(SearchBackendError) as excinfo:
        _indexer(host)._request("GET", "/_search")

    message = str(excinfo.value)
    assert "Elasticsearch request failed" in message, message
    assert "invalid port in URL" in message, message  # non-secret diagnostic kept
    assert _CANARY not in message, "URL password leaked into request error: " + message
    assert "[REDACTED]" in message, message
