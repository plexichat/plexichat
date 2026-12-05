"""Regression: webhook username overrides must be HTML-escaped in payloads."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "payload, expected",
    [
        ("<img src=x onerror=alert(1)", "&lt;img"),
        ('x" onmouseover="alert(1)', "&quot;"),
        ("x' onfocus='alert(1)", "&#x27;"),
    ],
)
def test_username_override_is_html_escaped(webhook_with_token, payload, expected):
    setup = webhook_with_token
    result = setup["webhooks"].execute_webhook(
        webhook_id=setup["webhook"].id,
        token=setup["token"],
        content="escaped username regression",
        username=payload,
        wait=True,
    )
    assert payload not in result.username
    assert expected in result.username
