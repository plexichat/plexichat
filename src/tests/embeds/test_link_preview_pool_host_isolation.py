"""Owned link-preview clients must never be shared across hostnames.

Fetches are IP-pinned: httpx sees ``https://<pinned-ip>:443`` and the real
host survives only in the ``Host`` header and the ``sni_hostname``
extension. httpcore pools connections by that URL origin alone
(scheme/host/port) and applies SNI only when a connection is first
opened, so one pooled client shared by every preview would reuse a warm
TLS connection opened (and certificate-checked) for host A for a fetch
minted for host B whenever both names resolve to the same address --
returning A's vhost response for B's URL and skipping B's certificate
verification. Each hostname must get its own owned client/pool; reuse
stays allowed within a host. This mirrors the webhook deliverer and the
federation transports.

Assertions are scalar/attribute checks against in-process fakes: no
sockets, no DNS.
"""

from __future__ import annotations

import sys
import types
from unittest.mock import Mock

import pytest

from src.core.embeds import link_preview as link_preview_module

pytestmark = pytest.mark.unit

_SHARED_IP = "93.184.216.34"
_HTML = b"<html><head><title>ok</title></head><body>ok</body></html>"


class _Response:
    def __init__(self, status_code=200, headers=None):
        self.status_code = status_code
        self.headers = headers or {"content-type": "text/html"}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_bytes(self):
        return iter([_HTML])


class _FakeClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.is_closed = False
        self.closed = False
        self.calls = []
        type(self).instances.append(self)
        self._redirect_next = None

    def stream(self, method, url, headers=None, follow_redirects=None, extensions=None):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "extensions": dict(extensions or {}),
            }
        )
        if self._redirect_next is not None:
            location = self._redirect_next
            self._redirect_next = None
            return _Response(302, headers={"location": location})
        return _Response(200)

    def close(self):
        self.closed = True
        self.is_closed = True


@pytest.fixture
def pooled(monkeypatch):
    _FakeClient.instances = []
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FakeClient
    fake_httpx.Timeout = lambda *args, **kwargs: ("timeout", args, kwargs)
    fake_httpx.Limits = lambda *args, **kwargs: ("limits", args, kwargs)
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    service = link_preview_module.LinkPreviewService(Mock())
    yield service
    for client in _FakeClient.instances:
        client.close()


def _fetch(service, host):
    content, final_url, content_type = service._fetch_with_redirects(
        f"https://{host}/page", host, _SHARED_IP
    )
    assert content == _HTML
    assert content_type.startswith("text/html")
    return final_url


def test_owned_clients_are_isolated_per_hostname(pooled):
    _fetch(pooled, "peer-a.example")
    _fetch(pooled, "peer-b.example")

    assert len(_FakeClient.instances) == 2
    client_a, client_b = _FakeClient.instances
    assert client_a is not client_b
    assert len(client_a.calls) == 1
    assert len(client_b.calls) == 1
    # Both fetches went to the same pinned-IP URL; only Host/SNI differ --
    # which is exactly why the pool must not be shared.
    assert client_a.calls[0]["url"] == f"https://{_SHARED_IP}:443/page"
    assert client_b.calls[0]["url"] == f"https://{_SHARED_IP}:443/page"
    assert client_a.calls[0]["headers"]["Host"] == "peer-a.example"
    assert client_b.calls[0]["headers"]["Host"] == "peer-b.example"
    assert client_a.calls[0]["extensions"] == {"sni_hostname": "peer-a.example"}
    assert client_b.calls[0]["extensions"] == {"sni_hostname": "peer-b.example"}
    for client in (client_a, client_b):
        assert client.kwargs["trust_env"] is False
        assert client.kwargs["follow_redirects"] is False


def test_same_hostname_reuses_its_client(pooled):
    _fetch(pooled, "peer-a.example")
    _fetch(pooled, "peer-a.example")

    assert len(_FakeClient.instances) == 1
    assert len(_FakeClient.instances[0].calls) == 2
    # The no-argument compat form names the most recently used client.
    assert pooled._get_http_client() is _FakeClient.instances[0]


def test_pool_key_ignores_case_and_trailing_dot(pooled):
    first = pooled._get_http_client("PEER-A.example.")
    second = pooled._get_http_client("peer-a.example")
    third = pooled._get_http_client("Peer-B.EXAMPLE")

    assert first is second
    assert third is not first
    assert len(_FakeClient.instances) == 2


def test_cross_host_redirect_hop_uses_the_new_hosts_client(pooled, monkeypatch):
    def _validate(redirect_url, current_hostname, current_scheme=None):
        return ("peer-b.example", _SHARED_IP)

    monkeypatch.setattr(pooled, "_validate_redirect", _validate)
    client_a = pooled._get_http_client("peer-a.example")
    client_a._redirect_next = "https://peer-b.example/other"

    _fetch(pooled, "peer-a.example")

    assert len(_FakeClient.instances) == 2
    client_a, client_b = _FakeClient.instances
    assert len(client_a.calls) == 1
    assert len(client_b.calls) == 1
    assert client_b.calls[0]["url"] == f"https://{_SHARED_IP}:443/other"
    assert client_b.calls[0]["headers"]["Host"] == "peer-b.example"
    assert client_b.calls[0]["extensions"] == {"sni_hostname": "peer-b.example"}


def test_injected_client_is_returned_for_every_hostname(pooled):
    injected = _FakeClient()
    _FakeClient.instances = []
    pooled._http_client = injected

    assert pooled._get_http_client("peer-a.example") is injected
    assert pooled._get_http_client("peer-b.example") is injected
    assert pooled._get_http_client() is injected
    assert _FakeClient.instances == []

    _fetch(pooled, "peer-a.example")
    assert len(injected.calls) == 1
