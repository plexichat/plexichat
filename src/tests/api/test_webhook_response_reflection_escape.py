"""Stored webhook fields must not be reflected as raw markup by responses."""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import src.api.routes.webhooks as route_mod

pytestmark = pytest.mark.unit

PAYLOAD = '<img src=x onerror="alert(document.cookie)">'


def _stored(name, avatar_url=None):
    return SimpleNamespace(
        id=1,
        channel_id=2,
        server_id=3,
        creator_id=4,
        name=name,
        avatar_url=avatar_url,
        created_at=0,
    )


def test_stored_markup_is_escaped_in_webhook_response():
    result = route_mod._webhook_to_response(_stored(PAYLOAD))
    assert PAYLOAD not in result.name
    assert "<img" not in result.name
    assert "&lt;img" in result.name


def test_js_attribute_payload_is_escaped_in_webhook_response():
    result = route_mod._webhook_to_response(_stored('x" onmouseover="alert(1)'))
    assert '" onmouseover="' not in result.name
    assert "&quot;" in result.name


def test_non_http_avatar_url_is_dropped_on_read():
    result = route_mod._webhook_to_response(
        _stored("release-ci", "javascript:alert(1)")
    )
    assert result.avatar_url is None


def test_benign_fields_are_unchanged():
    result = route_mod._webhook_to_response(
        _stored("release-ci", "https://example.test/a.png")
    )
    assert result.name == "release-ci"
    assert result.avatar_url == "https://example.test/a.png"


def test_response_builder_reuses_the_shared_read_time_guards():
    builder = inspect.getsource(route_mod._webhook_to_response)
    assert "_safe_webhook_name" in builder
    assert "_safe_webhook_avatar_url" in builder
    assert "RejectUICharacters" in inspect.getsource(route_mod)
