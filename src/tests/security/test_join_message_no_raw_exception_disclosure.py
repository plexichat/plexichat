"""Federated-message failures must not echo raw outbound exception text.

``PlexiJoinManager._post_signed`` returns ``{"success": False, "error":
str(e)}`` from a broad ``except Exception`` around an outbound httpx call.
That exception text can carry a peer URL with embedded credentials (a DSN),
a local CA-bundle path, or SQL/DSN fragments (CWE-209). The client-facing
``POST /Join/{id}/message`` route copied that field verbatim into the
``body.error.message`` its web client parses. The detail belongs in the
server log only; clients get a stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.join as join_route

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "SELECT * FROM plexijoin_connections WHERE id = ? "
    "/srv/plexichat/internal/certs/ca-bundle.pem "
    "https://svc:Sup3rSecret@peer.internal/api/v1/join/message"
)
SAFE = "Federated message could not be delivered"


class _Request:
    def json(self):
        return {"message_type": "chat.message", "payload": {}}


class _Manager:
    def __init__(self, result):
        self._result = result

    async def send_message(self, *args, **kwargs):
        return self._result


def _call(monkeypatch, result):
    monkeypatch.setattr(join_route, "_require_manage", lambda request, user: 1)
    monkeypatch.setattr(join_route, "_get_manager", lambda request: _Manager(result))
    with pytest.raises(join_route.JoinApiError) as exc:
        asyncio.run(
            join_route.send_join_message(
                _Request(), "123", SimpleNamespace()
            )
        )
    return exc.value


def test_join_message_does_not_echo_raw_outbound_exception(monkeypatch):
    err = _call(monkeypatch, {"success": False, "error": f"ConnectError: {CANARY}"})
    assert err.status_code == 400
    # Scalar assertions: stable client value only, no raw exception detail.
    assert err.message == SAFE
    assert CANARY not in err.message


def test_join_message_without_error_keeps_generic_message(monkeypatch):
    err = _call(monkeypatch, {"success": False, "error": ""})
    assert err.status_code == 400
    assert err.message == "Failed to send federated message"


def test_join_message_not_found_still_maps_to_404(monkeypatch):
    err = _call(monkeypatch, {"success": False, "error": "Connection not found"})
    assert err.status_code == 404
