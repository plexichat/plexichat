"""Pinned webhook delivery must not be rerouted by proxy environment vars.

``pinned_request_target`` rewrites the endpoint to the SSRF-approved IP so the
HTTP client connects to that IP directly (no second DNS lookup). An HTTP client
that honours ``HTTP_PROXY``/``HTTPS_PROXY`` from the environment defeats that
guarantee: the TCP connection goes to the proxy, an authority the SSRF gate
never vetted, instead of the pinned address. This is the same failure the Web
Push transport already closes with ``session.trust_env = False``.

The test is functional: it stands up a real proxy server and a real origin
server on loopback, points the pinned IP at the origin, sets ``HTTP_PROXY`` at
the proxy, and asserts the POST reaches the *origin*, not the proxy.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

from src.core.webhooks import delivery as delivery_module


class _OriginHandler(BaseHTTPRequestHandler):
    seen: List[Tuple[str, Dict[str, str]]] = []

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args: Any) -> None:
        pass


class _ProxyHandler(BaseHTTPRequestHandler):
    seen: List[Tuple[str, Dict[str, str]]] = []

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.path, dict(self.headers)))
        # A proxy that does not forward: it answers on its own authority.
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"PROXY")

    def log_message(self, *args: Any) -> None:
        pass


def _serve(handler: Any) -> HTTPServer:
    handler.seen = []
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_pinned_webhook_post_bypasses_proxy_environment(monkeypatch: Any) -> None:
    proxy = _serve(_ProxyHandler)
    origin = _serve(_OriginHandler)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)

    # The gate approved a public hostname and a (loopback, for this test) IP.
    # The transport must connect to that IP, carrying the hostname in Host.
    monkeypatch.setattr(
        delivery_module,
        "validate_delivery_endpoint",
        lambda url, **kwargs: ("public.example", "127.0.0.1"),
    )

    deliverer = delivery_module.WebhookDeliverer(timeout=3.0)
    try:
        status = deliverer.deliver(
            {
                "endpoint_url": f"http://public.example:{origin.server_port}/hook",
                "payload": {"event": "test"},
            }
        )
    finally:
        deliverer._session().close()
        proxy.shutdown()
        origin.shutdown()
        proxy.server_close()
        origin.server_close()

    assert status == 200
    # The pinned POST must reach the origin directly; the proxy must see nothing.
    assert len(_ProxyHandler.seen) == 0, (
        "HTTP_PROXY rerouted the pinned connection to an unvetted proxy"
    )
    assert len(_OriginHandler.seen) == 1, (
        "pinned POST did not reach the SSRF-approved address"
    )
    _path, headers = _OriginHandler.seen[0]
    assert headers.get("Host") == f"public.example:{origin.server_port}"
