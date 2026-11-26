"""Admin PlexiJoin connection-test errors must not echo raw exception text.

``PlexiJoinManager.test_connection`` stores ``str(e)`` under ``error`` for a
blocked SSRF target (``RemoteURLBlockedError`` wrapping the URL validator) and
for any outbound exception. That text can embed the remote URL, a resolved
internal address, a DSN/proxy fragment or a filesystem path (CWE-209). The
admin ``test_connection`` route returned that dict verbatim in a 200 response
body, which the error middleware's 5xx sanitizer never touches. The detail
belongs in the server log; the client gets a stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.admin.plexijoin as plexijoin

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "remote_url blocked: https://svc:Sup3rSecret@internal.example:8443/v1/health "
    "resolves to 10.0.0.5; /etc/plexichat/federation/ca-bundle.pem; "
    "SELECT * FROM plexijoin_connections WHERE id = ?"
)
SAFE = "Connection test failed"


class _FakeRequest:
    client = SimpleNamespace(host="127.0.0.1")
    headers = {}


class _FakeManager:
    def __init__(self, result):
        self._result = result

    async def test_connection(self, connection_id):
        return dict(self._result)


def _call(monkeypatch, result):
    monkeypatch.setattr(plexijoin, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        plexijoin, "require_admin_permission", lambda request, perm: 7
    )
    monkeypatch.setattr(
        plexijoin,
        "_get_plexijoin_manager",
        lambda request, **kwargs: _FakeManager(result),
    )
    return asyncio.run(plexijoin.test_connection(_FakeRequest(), 7))


def test_connection_test_error_does_not_echo_raw_exception(monkeypatch):
    body = _call(monkeypatch, {"success": False, "error": CANARY})
    assert body["error"] == SAFE
    dumped = str(body)
    assert CANARY not in dumped
    assert "Sup3rSecret" not in dumped
    assert "10.0.0.5" not in dumped
    assert "ca-bundle.pem" not in dumped


def test_connection_test_success_shape_unchanged(monkeypatch):
    body = _call(
        monkeypatch,
        {"success": True, "status_code": 200, "remote_status": {"ok": True}},
    )
    assert body == {
        "success": True,
        "status_code": 200,
        "remote_status": {"ok": True},
    }


def test_connection_test_without_error_keeps_none(monkeypatch):
    body = _call(monkeypatch, {"success": False, "error": None})
    assert body["error"] is None
