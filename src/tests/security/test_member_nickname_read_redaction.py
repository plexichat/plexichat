"""Regression: non-admin member-list reads redact stored free text.

``GET /servers/{server_id}/members`` is a regular-user (non-admin) list endpoint
that returns each stored ``nickname`` verbatim from the service layer. Write-time
validation only protects newly written rows, so a legacy row can still carry a
pasted credential that reaches every server member on read. Pin read-time
``redact_secrets`` on that field so a canary never reaches a regular user.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import src.api.routes.servers.members as members

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-member-nickname"
_CANARY = f"Q3 triage api_key={_SECRET}"


def _token():
    return SimpleNamespace(user_id=1, token_type="user")


def _run(monkeypatch, nickname):
    class _Member:
        def __init__(self):
            self.id = 10
            self.user_id = 2
            self.nickname = nickname
            self.joined_at = 1
            self.roles = []
            self.timeout_until = None
            self.timeout_reason = None

    class _Servers:
        def get_members(self, viewer_id, sid, limit, after_id):
            assert viewer_id == 1 and sid == 3
            return [_Member()]

    class _Auth:
        def get_user_profiles_bulk(self, user_ids):
            return {}

    monkeypatch.setattr(members.api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(members.api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(members.api, "get_presence", lambda: None)
    # __wrapped__ bypasses the @cached decorator for a focused unit test.
    return members.get_server_members.__wrapped__(
        server_id="3", limit=50, current_user=_token()
    )


def test_member_nickname_read_redacts_stored_secret(monkeypatch):
    result = _run(monkeypatch, _CANARY)
    row = result.items[0]
    assert "Q3 triage" in row.nickname
    assert _SECRET not in row.nickname, (
        "stored credential leaked via member nickname read"
    )
    assert "[REDACTED]" in row.nickname


def test_member_nickname_read_keeps_benign_text(monkeypatch):
    result = _run(monkeypatch, "Nightly build helper")
    assert result.items[0].nickname == "Nightly build helper"


def test_member_list_route_invokes_redact_secrets():
    src = inspect.getsource(members.get_server_members)
    assert "redact_secrets(nickname)" in src
