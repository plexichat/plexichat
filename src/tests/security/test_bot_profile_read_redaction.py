"""Regression: public bot-profile reads must redact stored free text.

``GET /bots/profiles/{application_id}`` is a public, non-admin surface. It
returns the bot developer's stored ``description`` / ``short_description`` and
profile URLs verbatim. Those columns are free text (and a URL can carry
userinfo credentials) written without scrubbing, so a credential pasted into
an older profile row reaches any anonymous viewer of the public profile.
Admin reads already scrub equivalent fields; this user-facing read must too.
"""

from typing import cast

import pytest

APP_ID = 123456789
SECRET = "sk_live_51Hx9Q2eZvKYlo2CplaintextSECRET"
STORE_DESC = "A friendly moderation bot. api_key=%s - contact us" % SECRET
STORE_SHORT = "token=%s" % SECRET
STORE_URL = "https://user:hunter2@evil.example/hook"


class _FakeProfile:
    application_id = APP_ID
    description = STORE_DESC
    short_description = STORE_SHORT
    avatar_url = "https://cdn.example/a.png"
    banner_url = None
    website_url = STORE_URL
    support_url = "https://example.com/support"
    github_url = "https://github.com/example"
    tags = ["chat"]
    nsfw = False
    private = False


class _FakeApps:
    def get_bot_profile(self, application_id, viewer_id=None):
        return _FakeProfile()


@pytest.mark.asyncio
async def test_public_bot_profile_read_redacts_stored_free_text(monkeypatch):
    import src.api.routes.bots as mod

    monkeypatch.setattr(
        mod.applications, "get_bot_profile", _FakeApps().get_bot_profile
    )

    result = await mod.get_bot_profile(
        application_id=cast(int, APP_ID),
        current_user=None,
    )

    blob = "%s %s %s" % (
        result.description,
        result.short_description,
        result.website_url,
    )
    assert SECRET not in blob, "stored credential leaked via public bot-profile read"
    assert "hunter2" not in result.website_url, "URL userinfo credential leaked"
    assert "[REDACTED]" in blob


@pytest.mark.asyncio
async def test_bot_profile_read_keeps_benign_text(monkeypatch):
    import src.api.routes.bots as mod

    class _BenignProfile(_FakeProfile):
        description = "A friendly chat moderation bot"
        short_description = "moderation helper"
        website_url = "https://example.com"

    class _BenignApps:
        def get_bot_profile(self, application_id, viewer_id=None):
            return _BenignProfile()

    monkeypatch.setattr(
        mod.applications, "get_bot_profile", _BenignApps().get_bot_profile
    )

    result = await mod.get_bot_profile(
        application_id=cast(int, APP_ID),
        current_user=None,
    )
    assert result.description == "A friendly chat moderation bot"
    assert result.short_description == "moderation helper"
    assert result.website_url == "https://example.com"
