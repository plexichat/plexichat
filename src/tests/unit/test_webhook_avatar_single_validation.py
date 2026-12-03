"""Bounded-work guard: a webhook avatar URL is parsed once, not twice.

The three webhook request models declare ``avatar_url`` as ``HttpUrl``, whose
single ``validate_http_url`` boundary check already parses and validates the
URL. They used to add a second ``@field_validator("avatar_url")`` that parsed
the very same value again (a duplicate ``urlparse``/``require_http_url`` pass
per create, update and execute request). This test counts URL parses so the
duplicate work cannot silently return.
"""

import urllib.parse

import pytest

import src.core.security.hardening.urls as hardening_urls
from src.api.schemas.webhooks import (
    WebhookCreateRequest,
    WebhookExecuteRequest,
    WebhookUpdateRequest,
)


@pytest.mark.parametrize(
    "model, kwargs",
    [
        (WebhookCreateRequest, {"channel_id": "123", "name": "hook"}),
        (WebhookUpdateRequest, {"name": "hook"}),
        (WebhookExecuteRequest, {}),
    ],
)
def test_avatar_url_is_parsed_exactly_once(monkeypatch, model, kwargs):
    calls = []
    real_urllib_parse = urllib.parse.urlparse
    real_hardening_parse = hardening_urls.urlparse

    def counting_urllib(*args, **parse_kwargs):
        calls.append("urllib.parse.urlparse")
        return real_urllib_parse(*args, **parse_kwargs)

    def counting_hardening(*args, **parse_kwargs):
        calls.append("hardening.urls.urlparse")
        return real_hardening_parse(*args, **parse_kwargs)

    # The HttpUrl annotation reaches urlparse through hardening.urls; a stray
    # per-model validator may import it from urllib.parse directly. Cover both.
    monkeypatch.setattr(urllib.parse, "urlparse", counting_urllib)
    monkeypatch.setattr(hardening_urls, "urlparse", counting_hardening)

    url = "https://example.com/avatar.png"
    validated = model(**kwargs, avatar_url=url)

    assert validated.avatar_url == url
    assert len(calls) == 1, f"avatar_url parsed {len(calls)} times: {calls}"


@pytest.mark.parametrize(
    "model, kwargs",
    [
        (WebhookCreateRequest, {"channel_id": "123", "name": "hook"}),
        (WebhookUpdateRequest, {"name": "hook"}),
        (WebhookExecuteRequest, {}),
    ],
)
def test_avatar_url_guard_is_not_weakened(model, kwargs):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        model(**kwargs, avatar_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        model(**kwargs, avatar_url="https://user:pass@example.com/a.png")
