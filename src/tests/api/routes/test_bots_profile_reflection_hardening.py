"""Regression: public bot-profile reads must not reflect stored markup."""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import src.api.routes.bots as bots_route
from src.api.routes.bots import BotProfileResponse

PAYLOADS = [
    '<img src=x onerror="alert(1)">',
    "<script>alert(1)</script>",
    "<svg/onload=alert(1)>",
]


@pytest.mark.applications
@pytest.mark.parametrize("payload", PAYLOADS)
def test_profile_response_strips_markup(payload):
    resp = BotProfileResponse(
        application_id="1",
        description=f"desc {payload}",
        short_description=payload,
        tags=[payload, "clean"],
    )
    for rendered in (resp.description, resp.short_description, *resp.tags):
        assert "<" not in rendered and ">" not in rendered
    assert "clean" in resp.tags


@pytest.mark.applications
def test_public_profile_read_strips_markup():
    profile = SimpleNamespace(
        application_id=123,
        description=PAYLOADS[0],
        short_description=PAYLOADS[1],
        avatar_url="https://cdn.example.com/a.png",
        banner_url=None,
        website_url="https://example.com",
        support_url=None,
        github_url=None,
        tags=[PAYLOADS[2], "clean"],
        nsfw=False,
        private=False,
    )
    with patch.object(bots_route.applications, "get_bot_profile", return_value=profile):
        result = asyncio.run(
            bots_route.get_bot_profile(application_id=123, current_user=None)
        )
    assert "<" not in result.description and ">" not in result.description
    assert "<" not in result.short_description and ">" not in result.short_description
    assert all("<" not in t and ">" not in t for t in result.tags)
    assert "clean" in result.tags
