"""``/search/health`` must not relay raw backend exception text.

The endpoint is reachable by *any* authenticated user (it is a client/Docker
diagnostic, not an admin route). It calls each search indexer's
``get_stats()`` and returns the resulting dict verbatim as ``stats``. Every
indexer (postgres, sqlite_fts5, meilisearch, elasticsearch) puts
``str(exc)`` under an ``error`` key when its backend probe fails. That string
can carry a DSN with an embedded password, a backend hostname, a filesystem
path, or query text -- exactly the internal detail the endpoint's own
exception handler deliberately withholds from the same callers.

Pin the boundary: even when an indexer hands back a credential-bearing error
string, the health response must not contain it.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api as api
from src.api.middleware.authentication import get_current_user
from src.api.routes import search as search_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]

# A credential-bearing backend DSN fragment -- the kind of value a DB/driver
# exception embeds and that must never reach a non-admin caller.
CANARY = "postgresql://svc:Sup3rSecret@db.internal:5432/plexichat"


class _Indexer:
    """Indexer whose failure stats mirror the real backends' error payload."""

    def get_stats(self):
        return {
            "backend": "postgres",
            "healthy": False,
            "error": f"connection failed: {CANARY}",
        }

    def health_check(self):
        return True


class _Manager:
    _indexer = _Indexer()
    _config = {"backend": "postgres"}


class _SearchModule:
    _config = {"backend": "postgres"}

    def get_manager(self):
        return _Manager()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(api, "get_search", lambda: _SearchModule())
    app = FastAPI()
    app.include_router(search_routes.router)
    # Any authenticated user may call this diagnostic -- that is the point.
    app.dependency_overrides[get_current_user] = lambda: object()
    with TestClient(app) as test_client:
        yield test_client


def test_search_health_does_not_echo_backend_exception(client):
    response = client.get("/search/health")

    # Non-vacuous: a real health response was produced from the failing
    # indexer stats (not a 404/500 or an empty stub).
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is True
    assert isinstance(body["stats"], dict)

    # The canary (raw backend exception / DSN with a credential) must never
    # reach the caller, neither in the rendered body nor in parsed JSON.
    assert CANARY not in response.text
    assert CANARY not in str(body)
