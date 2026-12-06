"""Regression: non-admin webhook-list reads redact stored free text.

``GET /servers/{server_id}/webhooks`` is a regular-user (non-admin) list
endpoint. It returns each stored ``name`` verbatim from the service layer;
write-time validation only protects newly written rows, so a legacy row can
still carry a pasted credential that reaches a server member on read. Pin
read-time ``redact_secrets`` so the canary never reaches a regular user's
response.
"""

from types import SimpleNamespace
from typing import cast

import pytest

from src.core.auth.models import TokenInfo

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-webhook-name"
_CANARY = f"Deploy hook api_key={_SECRET}"


def _fake_module(monkeypatch, name):
    import src.api.routes.servers.webhooks as webhook_module

    class _Webhook:
        def __init__(self, name):
            self.id = 1
            self.channel_id = 2
            self.server_id = 3
            self.creator_id = 4
            self.name = name
            self.avatar_url = None
            self.created_at = 1700000000000

    class _Webhooks:
        def get_server_webhooks(self, user_id, sid, limit=50, offset=0):
            return [_Webhook(name)]

    monkeypatch.setattr(webhook_module.api, "get_webhooks", lambda: _Webhooks())
    return webhook_module


async def _list(mod):
    return await mod.get_server_webhooks(
        server_id="3",
        current_user=cast(TokenInfo, SimpleNamespace(user_id=1, token_type="user")),
        limit=50,
        offset=0,
    )


@pytest.mark.asyncio
async def test_server_webhook_list_read_redacts_stored_free_text(monkeypatch):
    mod = _fake_module(monkeypatch, _CANARY)
    result = await _list(mod)
    name = result[0].name
    # Non-vacuity: the row really came back and benign text survived.
    assert "Deploy hook" in name
    assert _SECRET not in name, "stored credential leaked via webhook-name read"
    assert "[REDACTED]" in name


@pytest.mark.asyncio
async def test_server_webhook_list_read_keeps_benign_text(monkeypatch):
    mod = _fake_module(monkeypatch, "Nightly deploy hook")
    result = await _list(mod)
    assert result[0].name == "Nightly deploy hook"


def test_server_webhook_list_route_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    import inspect
    import src.api.routes.servers.webhooks as mod

    assert "redact_secrets" in inspect.getsource(mod.get_server_webhooks)
