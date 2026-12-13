"""Owned webhook clients must never be shared across endpoint hostnames.

Deliveries are IP-pinned: httpx sees ``https://<pinned-ip>:443`` and the real
endpoint survives only in the ``Host`` header and the ``sni_hostname``
extension. httpcore pools connections by that URL origin alone
(scheme/host/port) and applies SNI only when a connection is first opened,
so one pooled client shared by every endpoint would reuse a warm TLS
connection opened (and certificate-checked) for host A for a signed POST
minted for host B whenever both names resolve to the same address --
leaking the replayable signature to A and skipping B's certificate
verification. Each endpoint hostname must get its own owned client/pool;
reuse stays allowed within a host. This mirrors the federation transports.

Assertions are scalar/attribute checks against in-process fakes: no
sockets, no DNS.
"""

from __future__ import annotations

import time
import types

import pytest

from src.core.webhooks import delivery as delivery_module

pytestmark = pytest.mark.unit

_SHARED_IP = "93.184.216.34"


class _Response:
    def __init__(self, status_code=200, headers=None):
        self.status_code = status_code
        self.headers = headers or {}


class _FakeClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.is_closed = False
        self.posts = []
        self.closed = False
        type(self).instances.append(self)
        # First POST from the redirect test's client carries the redirect.
        self._redirect_next = False

    def post(
        self, url, content=None, json=None, headers=None, extensions=None, **kwargs
    ):
        self.posts.append(
            {
                "url": url,
                "content": content,
                "json": json,
                "headers": dict(headers or {}),
                "extensions": extensions,
            }
        )
        if self._redirect_next:
            self._redirect_next = False
            return _Response(302, headers={"Location": "https://peer-b.example/hook2"})
        return _Response(200)

    def close(self):
        self.closed = True
        self.is_closed = True


def _host_of(url):
    return "peer-a.example" if "peer-a" in url else "peer-b.example"


@pytest.fixture
def pooled(monkeypatch):
    _FakeClient.instances = []
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FakeClient
    monkeypatch.setattr(delivery_module, "httpx", fake_httpx)
    # Both endpoints pin to the SAME address: only the hostname differs.
    monkeypatch.setattr(
        delivery_module,
        "validate_delivery_endpoint",
        lambda url, **kwargs: (_host_of(url), _SHARED_IP),
    )
    yield
    for client in _FakeClient.instances:
        client.close()


def _record(url):
    return {
        "endpoint_url": url,
        "payload": {"event": "test"},
        "webhook_id": 1,
        "metadata": {
            "original_signing_headers": {
                "X-Plexichat-Signature": "sig",
                "X-Plexichat-Timestamp": str(int(time.time() * 1000)),
            }
        },
    }


def test_owned_clients_are_isolated_per_endpoint_hostname(pooled):
    deliverer = delivery_module.WebhookDeliverer()

    assert deliverer.deliver(_record("https://peer-a.example/hook")) == 200
    assert deliverer.deliver(_record("https://peer-b.example/hook")) == 200

    assert len(_FakeClient.instances) == 2
    client_a, client_b = _FakeClient.instances
    assert client_a is not client_b
    assert len(client_a.posts) == 1
    assert len(client_b.posts) == 1
    # Both POSTs went to the same pinned-IP URL; only Host/SNI differ --
    # which is exactly why the pool must not be shared.
    assert client_a.posts[0]["url"] == f"https://{_SHARED_IP}:443/hook"
    assert client_b.posts[0]["url"] == f"https://{_SHARED_IP}:443/hook"
    assert client_a.posts[0]["headers"]["Host"] == "peer-a.example"
    assert client_b.posts[0]["headers"]["Host"] == "peer-b.example"
    assert client_a.posts[0]["extensions"] == {"sni_hostname": "peer-a.example"}
    assert client_b.posts[0]["extensions"] == {"sni_hostname": "peer-b.example"}
    assert client_a.posts[0]["headers"]["X-Plexichat-Signature"] == "sig"
    # Owned clients keep the pinned-transport flags.
    for client in (client_a, client_b):
        assert client.kwargs["trust_env"] is False
        assert client.kwargs["follow_redirects"] is False


def test_same_hostname_reuses_its_client(pooled):
    deliverer = delivery_module.WebhookDeliverer()

    assert deliverer.deliver(_record("https://peer-a.example/hook1")) == 200
    assert deliverer.deliver(_record("https://peer-a.example/hook2")) == 200

    assert len(_FakeClient.instances) == 1
    assert len(_FakeClient.instances[0].posts) == 2
    # The no-argument compat form names the most recently used client.
    assert deliverer._session() is _FakeClient.instances[0]


def test_pool_key_ignores_case_and_trailing_dot(pooled):
    deliverer = delivery_module.WebhookDeliverer()

    first = deliverer._session("PEER-A.example.")
    second = deliverer._session("peer-a.example")
    third = deliverer._session("Peer-B.EXAMPLE")

    assert first is second
    assert third is not first
    assert len(_FakeClient.instances) == 2


def test_cross_host_redirect_hop_uses_the_new_hosts_client(pooled, monkeypatch):
    monkeypatch.setattr(
        delivery_module,
        "resolve_redirect_target",
        lambda logical_url, location, **kwargs: (
            location,
            _host_of(location),
            _SHARED_IP,
        ),
    )
    deliverer = delivery_module.WebhookDeliverer()
    # Arm peer A's pooled client so its first POST redirects to peer B;
    # deliver() must then hop through peer B's own pooled client.
    client_a = deliverer._session("peer-a.example")
    client_a._redirect_next = True

    assert deliverer.deliver(_record("https://peer-a.example/hook")) == 200

    assert len(_FakeClient.instances) == 2
    client_a, client_b = _FakeClient.instances
    assert len(client_a.posts) == 1
    assert len(client_b.posts) == 1
    assert client_b.posts[0]["headers"]["Host"] == "peer-b.example"
    assert client_b.posts[0]["extensions"] == {"sni_hostname": "peer-b.example"}
    # Stored signing headers stay withheld on the cross-host hop.
    assert "X-Plexichat-Signature" not in client_b.posts[0]["headers"]


def test_injected_client_is_returned_for_every_hostname(pooled):
    injected = _FakeClient()
    _FakeClient.instances = []
    deliverer = delivery_module.WebhookDeliverer(client=injected)

    assert deliverer._session("peer-a.example") is injected
    assert deliverer._session("peer-b.example") is injected
    assert deliverer._session() is injected
    assert _FakeClient.instances == []
