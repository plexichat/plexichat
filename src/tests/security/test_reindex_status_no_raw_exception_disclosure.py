"""Reindex status must not echo raw search-backend exception text.

``reindex_search``'s background worker stores ``str(e)`` from a broad
``except Exception`` around ``reindex_all`` in
``_reindex_status["last_error"]``, and ``reindex_status`` returned that field
verbatim to the admin client. A search-backend exception can carry a
Postgres/Elasticsearch/Meilisearch DSN or URL, SQL fragments, or an absolute
config path (CWE-209). The detail belongs in the server log; clients get a
stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.admin.reindex as reindex_route

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "psycopg2.OperationalError: connection to "
    "postgresql://svc:Sup3rSecret@db.internal:5432/plexichat failed; "
    "SELECT * FROM messages WHERE channel_id = ?; "
    "/etc/plexichat/search/ca-bundle.pem"
)
SAFE = "Reindex failed"


def _status(monkeypatch, last_error):
    monkeypatch.setattr(reindex_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        reindex_route, "require_admin_permission", lambda request, permission: 1
    )
    monkeypatch.setitem(reindex_route._reindex_status, "last_error", last_error)
    return asyncio.run(reindex_route.reindex_status(SimpleNamespace()))


def test_reindex_status_does_not_echo_raw_backend_exception(monkeypatch):
    body = _status(monkeypatch, CANARY)
    assert body["last_error"] == SAFE
    assert CANARY not in body["last_error"]


def test_reindex_status_without_error_keeps_none(monkeypatch):
    body = _status(monkeypatch, None)
    assert body["last_error"] is None
