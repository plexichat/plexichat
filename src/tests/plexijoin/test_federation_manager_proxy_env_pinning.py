"""PlexiJoin manager's outbound federation calls must ignore proxy env vars.

``test_connection`` and ``_post_signed`` SSRF-validate the remote URL, pin the
request to the approved IP (Host/SNI preserved), then build an
``httpx.AsyncClient``. With httpx's default ``trust_env=True``, HTTP_PROXY /
HTTPS_PROXY from the environment reroutes that pinned connection to a proxy the
SSRF gate never vetted. The artifact federation transport, the webhook
deliverer and the Web Push transport already close this gap with
``trust_env=False``; the manager must match them.

Two functional tests put a real proxy and a real origin on loopback: the pinned
IP points at the origin while HTTP_PROXY points at the proxy. Both outbound
calls must reach the origin, never the proxy.
"""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import httpx
import pytest

from src.core.plexijoin import manager as pj_manager

pytestmark = pytest.mark.integration

PUBLIC_HOST = "public.example"
PUBLIC_IP = "93.184.216.34"


class _OriginHandler(BaseHTTPRequestHandler):
    seen: list = []

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args: Any) -> None:
        pass


class _ProxyHandler(BaseHTTPRequestHandler):
    seen: list = []

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args: Any) -> None:
        pass


def _serve(handler: Any) -> HTTPServer:
    handler.seen = []
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def plexijoin(db):
    class _StubEnc:
        def encrypt(self, s):
            return "enc:" + s

        def decrypt(self, s):
            return s[len("enc:") :]

    return pj_manager.PlexiJoinManager(
        db, admin_logger=None, encryption_service=_StubEnc()
    )


def _set_proxy_env(monkeypatch: Any, proxy_port: int) -> None:
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy_port}")


def test_health_probe_bypasses_proxy_environment(plexijoin, monkeypatch):
    origin = _serve(_OriginHandler)
    proxy = _serve(_ProxyHandler)
    try:
        _set_proxy_env(monkeypatch, proxy.server_port)
        monkeypatch.setattr(
            pj_manager,
            "resolve_remote_target",
            lambda url: (PUBLIC_HOST, "127.0.0.1"),
        )
        conn = plexijoin.create_connection(
            remote_instance_id="proxy-peer",
            remote_url=f"http://{PUBLIC_HOST}:{origin.server_port}",
            shared_key="sekret",
            note="test",
            admin_id=1,
        )
        result = asyncio.run(plexijoin.test_connection(conn["id"]))
    finally:
        origin.shutdown()
        proxy.shutdown()
        origin.server_close()
        proxy.server_close()

    assert result["success"] is True
    assert _ProxyHandler.seen == [], "HTTP_PROXY rerouted the pinned health probe"
    assert len(_OriginHandler.seen) == 1, "probe did not reach the approved IP"
    _path, headers = _OriginHandler.seen[0]
    assert headers.get("Host") == f"{PUBLIC_HOST}:{origin.server_port}"


def test_signed_post_bypasses_proxy_environment(plexijoin, monkeypatch):
    origin = _serve(_OriginHandler)
    proxy = _serve(_ProxyHandler)
    try:
        _set_proxy_env(monkeypatch, proxy.server_port)
        monkeypatch.setattr(
            pj_manager,
            "resolve_remote_target",
            lambda url: (PUBLIC_HOST, "127.0.0.1"),
        )
        result = asyncio.run(
            plexijoin._post_signed(
                f"http://{PUBLIC_HOST}:{origin.server_port}",
                "sekret",
                "/api/v1/federation/message",
                {"content": "hi"},
            )
        )
    finally:
        origin.shutdown()
        proxy.shutdown()
        origin.server_close()
        proxy.server_close()

    assert result["success"] is True
    assert _ProxyHandler.seen == [], "HTTP_PROXY rerouted the pinned signed POST"
    assert len(_OriginHandler.seen) == 1, "POST did not reach the approved IP"
    path, headers = _OriginHandler.seen[0]
    assert path == "/api/v1/federation/message"
    assert headers.get("Host") == f"{PUBLIC_HOST}:{origin.server_port}"
    assert headers.get("x-plexijoin-signature")


def test_both_outbound_clients_disable_trust_env(plexijoin, monkeypatch):
    seen = []
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):
        seen.append(kwargs)
        kwargs["transport"] = httpx.MockTransport(
            lambda req: httpx.Response(200, json={})
        )
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    monkeypatch.setattr(
        pj_manager, "resolve_remote_target", lambda url: ("remote.example", PUBLIC_IP)
    )
    conn = plexijoin.create_connection(
        remote_instance_id="kwargs-peer",
        remote_url="https://remote.example",
        shared_key="sekret",
        note="test",
        admin_id=1,
    )
    asyncio.run(plexijoin.test_connection(conn["id"]))
    asyncio.run(plexijoin._post_signed("https://remote.example", "sekret", "/x", {}))

    assert len(seen) == 2, "expected one client for each outbound path"
    assert all(kw.get("trust_env") is False for kw in seen), seen
    assert all(kw.get("follow_redirects") is False for kw in seen), seen
