"""Regression: non-admin scheduled-message reads redact stored free text.

``GET /scheduled-messages`` is a regular-user (non-admin) list endpoint. It
returns each stored ``content`` verbatim from the service layer; write-time
validation only protects newly written rows, so a legacy row can still carry a
pasted credential that reaches the author on read. Pin read-time
``redact_secrets`` so the canary never reaches a regular user's response.
"""

from types import SimpleNamespace
from typing import cast

import pytest

from src.core.auth.models import TokenInfo

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-scheduled-content"
_CANARY = f"Remind the team: api_key={_SECRET}"


def _fake_module(monkeypatch, content):
    import src.api.routes.features.scheduled_messages as scheduled_module

    row = {
        "id": 5,
        "conversation_id": 2,
        "author_id": 1,
        "content": content,
        "scheduled_at": 1700000000003,
        "status": "pending",
        "created_at": 1700000000004,
    }

    class _ScheduledSvc:
        def __init__(self, db, participant_svc=None):
            pass

        def list_scheduled_messages(self, user_id, conv_id=None, status=None, limit=50):
            return [dict(row)]

    monkeypatch.setattr(scheduled_module, "ScheduledMessageService", _ScheduledSvc)
    monkeypatch.setattr(scheduled_module.api, "get_db", lambda: object())
    # The live channels.view gate has its own suite; this test pins the
    # read-time redaction of the row body.
    monkeypatch.setattr(
        scheduled_module,
        "_filter_scheduled_by_live_view",
        lambda rows, user_id: rows,
    )
    return scheduled_module


async def _list(mod):
    return await mod.list_scheduled_messages(
        conversation_id=None,
        status=None,
        limit=50,
        current_user=cast(TokenInfo, SimpleNamespace(user_id=1)),
    )


@pytest.mark.asyncio
async def test_scheduled_message_list_read_redacts_stored_free_text(monkeypatch):
    mod = _fake_module(monkeypatch, _CANARY)
    result = await _list(mod)
    content = result["scheduled_messages"][0]["content"]
    # Non-vacuity: the row really came back and benign text survived.
    assert "Remind the team" in content
    assert _SECRET not in content, "stored credential leaked via scheduled-message read"
    assert "[REDACTED]" in content


@pytest.mark.asyncio
async def test_scheduled_message_list_read_keeps_benign_text(monkeypatch):
    mod = _fake_module(monkeypatch, "Pay the invoice on Friday")
    result = await _list(mod)
    assert result["scheduled_messages"][0]["content"] == "Pay the invoice on Friday"


def test_scheduled_message_list_route_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    import inspect
    import src.api.routes.features.scheduled_messages as mod

    assert "redact_secrets" in inspect.getsource(mod.list_scheduled_messages)
