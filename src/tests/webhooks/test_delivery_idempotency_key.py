"""Outbound deliveries carry a stable per-delivery idempotency key.

A receiver that processed a POST but whose 2xx was lost must be able to dedupe
the retry. The key is derived from the immutable retry row id, so every attempt
of one delivery presents the same value and distinct deliveries never collide.
"""

import time

import pytest

from src.core.webhooks.delivery import WebhookDeliverer
from src.core.webhooks.retry import WebhookRetryQueue

IDEMPOTENCY_HEADER = "X-Plexichat-Event-Id"


class _RecorderClient:
    def __init__(self, statuses=None):
        self.statuses = list(statuses or [])
        self.calls = []

    def post(self, url, json=None, headers=None, extensions=None):
        self.calls.append({"url": url, "json": json, "headers": dict(headers or {})})
        status = self.statuses.pop(0) if self.statuses else 200
        return type("Response", (), {"status_code": status})()


@pytest.fixture
def retry_queue(db):
    return WebhookRetryQueue(db)


def _claim(queue, *, headers=None):
    queue.enqueue(
        webhook_id=1,
        event_type="message.created",
        payload={"content": "hi"},
        endpoint_url="https://example.com/hook",
        signing_headers=headers,
    )
    return queue.get_pending_retries()[0]


def test_retries_reuse_one_idempotency_key(retry_queue):
    record = _claim(retry_queue)
    client = _RecorderClient([500, 200])
    deliverer = WebhookDeliverer(client=client)

    assert deliverer.deliver(record) == 500
    assert deliverer.deliver(record) == 200

    keys = [call["headers"].get(IDEMPOTENCY_HEADER) for call in client.calls]
    assert keys == [str(record["id"]), str(record["id"])]


def test_distinct_deliveries_have_distinct_keys(retry_queue):
    first = _claim(retry_queue)
    second = _claim(retry_queue)
    client = _RecorderClient()
    deliverer = WebhookDeliverer(client=client)

    deliverer.deliver(first)
    deliverer.deliver(second)

    keys = [call["headers"].get(IDEMPOTENCY_HEADER) for call in client.calls]
    assert keys == [str(first["id"]), str(second["id"])]
    assert keys[0] != keys[1]


def test_stored_metadata_cannot_spoof_or_strip_idempotency_key(retry_queue):
    # A tampered/stale queue row supplies a forged key and a Connection token
    # naming that header as hop-by-hop; the server-authored value must survive.
    record = _claim(
        retry_queue,
        headers={
            IDEMPOTENCY_HEADER: "spoofed",
            "Connection": IDEMPOTENCY_HEADER,
            "X-Plexichat-Signature": "sig",
            "X-Plexichat-Timestamp": str(int(time.time() * 1000)),
        },
    )
    client = _RecorderClient()
    deliverer = WebhookDeliverer(client=client)

    deliverer.deliver(record)

    assert client.calls[0]["headers"][IDEMPOTENCY_HEADER] == str(record["id"])


def test_case_variant_metadata_cannot_spoof_idempotency_key(retry_queue):
    # HTTP header names are case-insensitive. A tampered/stale queue row may
    # carry a lowercase copy of the key; it must not survive sanitization and
    # be POSTed alongside the server-authored value, or a receiver reading the
    # first value would dedupe the wrong tenant's delivery.
    record = _claim(
        retry_queue,
        headers={
            IDEMPOTENCY_HEADER.lower(): "spoofed",
            "X-Plexichat-Signature": "sig",
            "X-Plexichat-Timestamp": str(int(time.time() * 1000)),
        },
    )
    client = _RecorderClient()
    deliverer = WebhookDeliverer(client=client)

    deliverer.deliver(record)

    captured = client.calls[0]["headers"]
    event_id_keys = [k for k in captured if k.lower() == IDEMPOTENCY_HEADER.lower()]
    assert event_id_keys == [IDEMPOTENCY_HEADER]
    assert captured[IDEMPOTENCY_HEADER] == str(record["id"])
