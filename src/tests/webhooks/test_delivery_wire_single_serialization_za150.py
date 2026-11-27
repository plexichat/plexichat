"""PERF-ZA150: one canonical derivation per webhook delivery.

A webhook delivery already derives the exact compact, sorted JSON bytes for
its size gate (and, on fan-out, shares that derivation through a bounded
cache). The transport then handed the parsed dict to the HTTP client's
``json=`` kwarg, which serialized the whole large payload a second time.
The delivery must POST the bytes it measured instead.

The fake client below emulates httpx's ``json=`` encoding by calling
``json.dumps`` once, so the bounded-work assertion counts every full payload
serialization in one delivery.
"""

import pytest

from src.core.webhooks import delivery as delivery_module
from src.core.webhooks.delivery import WebhookDeliverer, _PayloadSizeCache

PUBLIC_IP = "93.184.216.34"


class _Response:
    status_code = 200


class _CountingClient:
    """Record the exact wire body; emulate httpx's json= body encoding."""

    def __init__(self):
        self.bodies = []

    def post(self, url, json=None, content=None, headers=None, extensions=None):
        if content is None:
            content = json_module.dumps(json).encode("utf-8")
        self.bodies.append(content)
        return _Response()


import json as json_module  # noqa: E402  (used by the fake transport seam)


@pytest.fixture(autouse=True)
def _isolated_cache(monkeypatch):
    monkeypatch.setattr(
        delivery_module, "_PAYLOAD_SIZE_CACHE", _PayloadSizeCache(max_entries=4)
    )


def _deliverer(client, monkeypatch):
    deliverer = WebhookDeliverer(client=client)
    deliverer._build_target = staticmethod(
        lambda url, hostname, ip, headers: (url, dict(headers), {})
    )
    monkeypatch.setattr(
        delivery_module,
        "validate_delivery_endpoint",
        lambda url, allow_private_network=False: ("example.com", PUBLIC_IP),
    )
    return deliverer


def _count_payload_dumps(monkeypatch):
    real_dumps = delivery_module.json.dumps
    calls = []

    def counting_dumps(*args, **kwargs):
        calls.append(args[0] if args else None)
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(delivery_module.json, "dumps", counting_dumps)
    return calls


def _payload():
    return {"event": "za150", "blob": "x" * 8000, "nested": {"id": "42"}}


def _canonical(payload):
    return json_module.dumps(payload, sort_keys=True, separators=(",", ":"))


def test_delivery_derives_payload_once_for_gate_and_wire(monkeypatch):
    payload = _payload()
    canonical = _canonical(payload)
    client = _CountingClient()
    deliverer = _deliverer(client, monkeypatch)
    calls = _count_payload_dumps(monkeypatch)

    record = {
        "endpoint_url": "https://example.com/hook",
        "payload": payload,
        "payload_raw_json": canonical,
    }
    assert deliverer.deliver(record) == 200

    assert len(calls) == 1, (
        "webhook delivery serialized the payload %d times (expected 1)"
        % len(calls)
    )
    assert client.bodies == [canonical.encode("utf-8")]


def test_fanout_shares_one_derivation_across_deliveries(monkeypatch):
    payload = _payload()
    canonical = _canonical(payload)
    client = _CountingClient()
    deliverer = _deliverer(client, monkeypatch)
    calls = _count_payload_dumps(monkeypatch)

    for _ in range(5):
        assert (
            deliverer.deliver(
                {
                    "endpoint_url": "https://example.com/hook",
                    "payload": payload,
                    "payload_raw_json": canonical,
                }
            )
            == 200
        )

    assert len(calls) == 1, (
        "five deliveries fanned out from one event serialized the payload "
        "%d times (expected 1)" % len(calls)
    )
    assert client.bodies == [canonical.encode("utf-8")] * 5
