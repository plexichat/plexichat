"""Regression: gated static-client asset fetches must pin the approved IP.

``parse_outbound_url`` resolves an asset hostname once and approves an
address, but the fetcher used to throw that address away and call
``requests.get`` by hostname -- urllib3 resolved the name a second time, so a
rebinding release feed could answer public for the gate and loopback/private
for the connect (the exact DNS-rebinding window every other pinned fetcher in
this codebase closes). These tests prove, against a real local HTTP server,
that the connection lands on the *gate-approved* address (here 127.0.0.1,
handed in by the stub gate) while the original hostname still travels in the
``Host`` header, for both the initial asset fetch and a redirect hop.
"""

from __future__ import annotations

import io
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

import src.static_client.fetcher as fetcher
from src.static_client.fetcher import _download_to_stream

HOSTNAME = "cdn.example.com"


def _gate_to_loopback(monkeypatch):
    """Stub gate: approve ``HOSTNAME`` but pin it to 127.0.0.1."""

    def gate(url, field="url"):
        return SimpleNamespace(url=url, hostname=HOSTNAME, address="127.0.0.1")

    monkeypatch.setattr(fetcher, "parse_outbound_url", gate, raising=False)


class _Handler(BaseHTTPRequestHandler):
    seen = []  # list of (path, host_header)

    def do_GET(self):  # noqa: N802 - http.server naming
        type(self).seen.append((self.path, self.headers.get("Host", "")))
        if self.path == "/redir":
            port = self.server.server_address[1]
            self.send_response(302)
            self.send_header("Location", f"http://{HOSTNAME}:{port}/dist.zip")
            self.end_headers()
            return
        body = b"payload"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test output quiet
        pass


@pytest.fixture()
def local_server():
    _Handler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_initial_asset_fetch_connects_to_approved_address(monkeypatch, local_server):
    _gate_to_loopback(monkeypatch)
    out = io.BytesIO()

    written = _download_to_stream(
        f"http://{HOSTNAME}:{local_server}/dist.zip", out, timeout=5
    )

    # The hostname does not resolve to this server (the port is ephemeral and
    # the name is not this host): success is only possible because the fetch
    # connected to the gate-approved address. Scalar checks only.
    assert written == len(b"payload")
    assert out.getvalue() == b"payload"
    assert _Handler.seen == [
        ("/dist.zip", f"{HOSTNAME}:{local_server}")
    ]


def test_redirect_hop_is_pinned_to_its_approved_address(monkeypatch, local_server):
    _gate_to_loopback(monkeypatch)
    out = io.BytesIO()

    written = _download_to_stream(
        f"http://{HOSTNAME}:{local_server}/redir", out, timeout=5
    )

    assert written == len(b"payload")
    assert out.getvalue() == b"payload"
    assert [path for path, _host in _Handler.seen] == ["/redir", "/dist.zip"]
    assert _Handler.seen[1][1] == f"{HOSTNAME}:{local_server}"


def test_adapter_pins_host_and_https_sni_to_gate_values():
    from requests import Request

    adapter = fetcher._PinnedHTTPAdapter(
        address="93.184.216.34", hostname=HOSTNAME
    )
    captured = {}

    def capture(**kwargs):
        captured.update(kwargs)
        return "pool"

    adapter.poolmanager.connection_from_host = capture  # type: ignore[method-assign]

    for scheme in ("https", "http"):
        captured.clear()
        prepared = Request("GET", f"{scheme}://{HOSTNAME}/x").prepare()
        pool = adapter.get_connection_with_tls_context(prepared, True)
        assert pool == "pool"
        assert captured["host"] == "93.184.216.34"
        if scheme == "https":
            # TLS identity stays with the real hostname, not the pinned IP.
            assert captured["pool_kwargs"]["server_hostname"] == HOSTNAME
            assert captured["pool_kwargs"]["assert_hostname"] == HOSTNAME
        else:
            # http pools must not receive TLS-only kwargs.
            assert "server_hostname" not in captured["pool_kwargs"]


def test_fetch_pinned_forces_no_redirects_and_no_env_proxy(monkeypatch):
    seen = {}

    class _FakeResponse:
        status_code = 200

    class _FakeSession:
        def __init__(self):
            self.trust_env = True  # _fetch_pinned must turn this off
            self.mounted = []

        def mount(self, prefix, adapter):
            self.mounted.append(prefix)

        def get(self, url, **kwargs):
            seen["url"] = url
            seen["kwargs"] = kwargs
            seen["trust_env"] = self.trust_env
            seen["mounted"] = list(self.mounted)
            return _FakeResponse()

        def close(self):
            seen["closed"] = True

    monkeypatch.setattr(fetcher.requests, "Session", _FakeSession)

    resp = fetcher._fetch_pinned(
        f"https://{HOSTNAME}/dist.zip", HOSTNAME, "93.184.216.34", timeout=5
    )

    assert resp.status_code == 200
    assert seen["kwargs"]["allow_redirects"] is False
    assert seen["kwargs"]["proxies"] == {}
    assert seen["kwargs"]["headers"]["Host"] == HOSTNAME
    assert seen["trust_env"] is False
    assert seen["mounted"] == ["http://", "https://"]
    assert seen["closed"] is True
