"""Regression: non-admin application reads redact stored free text.

GET /applications (owner-scoped list) and GET /applications/{id} (detail)
serialize stored application name, description and icon text through
ApplicationResponse. Write-time validators only reject UI metacharacters and
control characters, so a legacy row carrying a pasted credential is echoed
verbatim to the owner on every read. Pin read-time redact_secrets on those
fields.
"""

from __future__ import annotations

import inspect

import pytest

from src.api.routes.applications import ApplicationResponse

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-app-name"
_CANARY_NAME = f"My App api_key={_SECRET}"
_CANARY_DESCRIPTION = f"desc token={_SECRET}"
_CANARY_EMOJI = f"app token={_SECRET}"


def _app(**overrides):
    data = dict(
        id=1,
        owner_id=2,
        name=_CANARY_NAME,
        description=_CANARY_DESCRIPTION,
        icon_emoji=_CANARY_EMOJI,
        icon_url="https://icons.example.test/a.png",
        bot_id=None,
        bot=False,
        bot_public=True,
        capabilities=None,
        allowed_scopes=[],
        created_at=1,
    )
    data.update(overrides)
    return ApplicationResponse(**data)


def test_application_read_redacts_stored_secret_at_read_time():
    resp = _app()
    assert _SECRET in _CANARY_NAME  # non-vacuity
    assert "[REDACTED]" in resp.name, "stored credential leaked via application name"
    assert _SECRET not in resp.name
    assert "[REDACTED]" in (resp.description or ""), "leaked via description"
    assert _SECRET not in (resp.description or "")
    assert "[REDACTED]" in (resp.icon_emoji or ""), "leaked via icon emoji"
    assert _SECRET not in (resp.icon_emoji or "")
    assert resp.name != _CANARY_NAME


def test_application_read_keeps_benign_text():
    resp = _app(
        name="My App",
        description="A useful app",
        icon_emoji="🚀",
        icon_url="https://icons.example.test/a.png",
    )
    assert resp.name == "My App"
    assert resp.description == "A useful app"
    assert resp.icon_emoji == "🚀"
    assert resp.icon_url == "https://icons.example.test/a.png"


def test_application_response_routes_through_redact_secrets():
    assert "redact_secrets" in inspect.getsource(ApplicationResponse)
