"""Canary: the live webhook bearer token never reaches a rendered log line.

``Webhook.token`` is the bearer credential accepted by
``POST /webhooks/{webhook_id}/{token}``. It used to be a plain dataclass field,
so ``repr(webhook)``/``str(webhook)`` -- the exact shapes produced by
``logger.debug("%s", webhook)`` and by traceback formatting -- wrote the raw
token verbatim. The canary below is logged through a captured handler and
asserted absent, while a non-secret field stays visible so the assertion cannot
pass vacuously.
"""

from __future__ import annotations

import logging

from src.core.webhooks.models import Webhook, WebhookType

_CANARY_TOKEN = "webhook.CANARY_SUPERSECRET_9f4b2a"


def _canary_webhook() -> Webhook:
    return Webhook(
        id=123456789012345678,
        channel_id=222222222222222222,
        server_id=333333333333333333,
        creator_id=444444444444444444,
        name="canary-webhook",
        webhook_type=WebhookType.INCOMING,
        token=_CANARY_TOKEN,
    )


def test_webhook_token_absent_from_repr_and_str():
    webhook = _canary_webhook()
    for rendered in (repr(webhook), str(webhook)):
        assert _CANARY_TOKEN not in rendered
        # Non-secret diagnostics survive the redaction.
        assert "Webhook" in rendered
        assert "canary-webhook" in rendered
        assert "123456789012345678" in rendered


def test_webhook_token_absent_from_captured_log_output(caplog):
    webhook = _canary_webhook()
    with caplog.at_level(logging.DEBUG):
        logging.getLogger(__name__).debug("handling %s", webhook)

    assert _CANARY_TOKEN not in caplog.text
    # Non-vacuity: the record really carried the webhook object.
    assert "Webhook" in caplog.text
    assert "123456789012345678" in caplog.text
