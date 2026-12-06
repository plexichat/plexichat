"""Pinned federation POSTs must not be rerouted by proxy environment vars.

``resolve_remote_target`` + ``pinned_request_target`` rewrite the endpoint to
the SSRF-approved IP so the HTTP client connects to that IP directly (no second
DNS lookup). An HTTP client that honours ``HTTP_PROXY``/``HTTPS_PROXY`` from the
environment defeats that guarantee: the TCP connection goes to the proxy, an
authority the SSRF gate never vetted, instead of the pinned address.

The webhook deliverer closes this gap with ``trust_env = False``; the artifact
federation transport pins the same way and must close it too. This is a
functional test: a real proxy and a real origin listen on loopback, the pinned
IP points at the origin, and ``HTTP_PROXY`` points at the proxy. The POST must
reach the origin, not the proxy.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

from src.core.artifacts import federation as federation_module
from src.core.artifacts.federation import (
    FEDERATION_EVENT_PATH,
    HttpFederationTransport,
)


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


def test_pinned_federation_post_bypasses_proxy_environment(monkeypatch: Any) -> None:
    proxy = _serve(_ProxyHandler)
    origin = _serve(_OriginHandler)
    try:
        for name in (
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_port}")
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")

        # The gate approved a public hostname and a (loopback, for this test)
        # IP. The transport must connect to that IP, carrying the hostname in
        # Host, regardless of the proxy environment.
        monkeypatch.setattr(
            federation_module,
            "resolve_remote_target",
            lambda url: ("public.example", "127.0.0.1"),
        )

        transport = HttpFederationTransport(
            plexijoin_manager=None, timeout=3.0, max_retries=0
        )
        transport._post_with_retry(
            f"http://public.example:{origin.server_port}",
            "shared-secret",
            {"event_type": "artifact.created"},
            FEDERATION_EVENT_PATH,
        )
    finally:
        proxy.shutdown()
        origin.shutdown()
        proxy.server_close()
        origin.server_close()

    assert len(_ProxyHandler.seen) == 0, (
        "HTTP_PROXY rerouted the pinned federation connection to an unvetted proxy"
    )
    assert len(_OriginHandler.seen) == 1, (
        "pinned POST did not reach the SSRF-approved address"
    )
    _path, headers = _OriginHandler.seen[0]
    assert headers.get("Host") == f"public.example:{origin.server_port}"
