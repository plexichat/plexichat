"""Stored webhook names must not be reflected as raw markup by channel listings."""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import src.api.routes.channels.webhooks as route_mod

pytestmark = pytest.mark.unit

PAYLOAD = '<img src=x onerror="alert(document.cookie)">'


def _stored(name):
    return SimpleNamespace(
        id=1,
        channel_id=2,
        server_id=3,
        creator_id=4,
        name=name,
        avatar_url=None,
        created_at=0,
    )


def test_stored_markup_is_escaped_on_read():
    result = route_mod._webhook_to_response(_stored(PAYLOAD))
    assert PAYLOAD not in result.name
    assert "<img" not in result.name
    assert "&lt;img" in result.name


def test_js_attribute_payload_is_escaped_on_read():
    result = route_mod._webhook_to_response(_stored('x" onmouseover="alert(1)'))
    assert '" onmouseover="' not in result.name
    assert "&quot;" in result.name


def test_benign_name_is_unchanged():
    result = route_mod._webhook_to_response(_stored("release-ci"))
    assert result.name == "release-ci"


def test_response_builder_reuses_the_shared_ui_policy():
    builder = inspect.getsource(route_mod._webhook_to_response)
    assert "_safe_webhook_name" in builder
    source = inspect.getsource(route_mod._safe_webhook_name)
    assert "_WEBHOOK_NAME_POLICY.check" in source
    assert "html_escape" in source
    # The policy object is declared at module level; verify it resolves to the
    # shared UI-text policy rather than a local reimplementation.
    assert "RejectUICharacters" in inspect.getsource(route_mod)
