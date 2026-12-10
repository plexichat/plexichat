"""Link-preview fetches must not be rerouted by proxy environment variables.

``_fetch_with_redirects`` rewrites the request URL to the IP the SSRF gate
approved (with the real hostname only in ``Host``/TLS SNI), so the HTTP client
connects to that address directly and there is no second DNS lookup a rebinding
server could exploit. A client that honours ``HTTP_PROXY``/``HTTPS_PROXY`` from
the environment defeats that guarantee: the TCP connection goes to the proxy --
an authority the SSRF gate never vetted -- instead of the pinned address, and
the proxy can answer the request without forwarding it. The webhook deliverer,
federation transports, artifact federation, Web Push and the static client all
close this with ``trust_env = False``; the embed fetcher must too.

The test is functional, mirroring
``src/tests/webhooks/test_delivery_proxy_env_pinning.py``: it stands up a real
proxy server and a real origin server on loopback, pins the request to the
origin address, points ``HTTP_PROXY`` at the proxy, and asserts the fetch
reaches the *origin* rather than the proxy.
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

from src.core.embeds.link_preview import LinkPreviewService

# The embeds test conftest monkeypatches ``socket.getaddrinfo`` with a
# deterministic fake that ignores the requested port (fine for URL validation,
# fatal for a real loopback connection). Capture the real resolver at import
# time -- before any fixture runs -- and restore it for this functional test.
_REAL_GETADDRINFO = socket.getaddrinfo

_ORIGIN_HTML = (
    b"<html><head><meta property='og:title' content='origin'></head>"
    b"<body>origin</body></html>"
)


class _OriginHandler(BaseHTTPRequestHandler):
    seen: List[Tuple[str, Dict[str, str]]] = []

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append((self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(_ORIGIN_HTML)))
        self.end_headers()
        self.wfile.write(_ORIGIN_HTML)

    def log_message(self, *args: Any) -> None:
        pass


class _ProxyHandler(BaseHTTPRequestHandler):
    seen: List[Tuple[str, Dict[str, str]]] = []

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append((self.path, dict(self.headers)))
        body = b"<html><head><title>proxy</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def _serve(handler: Any) -> HTTPServer:
    handler.seen = []
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_link_preview_fetch_bypasses_proxy_environment(
    monkeypatch: Any,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _REAL_GETADDRINFO)

    proxy = _serve(_ProxyHandler)
    origin = _serve(_OriginHandler)
    proxy_url = f"http://127.0.0.1:{proxy.server_port}"
    monkeypatch.setenv("HTTP_PROXY", proxy_url)
    monkeypatch.setenv("http_proxy", proxy_url)
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)

    service = LinkPreviewService(db=None)
    try:
        content, _final_url, content_type = service._fetch_with_redirects(
            f"http://public.example:{origin.server_port}/page",
            "public.example",
            "127.0.0.1",
        )
    finally:
        if service._http_client is not None:
            service._http_client.close()
        proxy.shutdown()
        origin.shutdown()
        proxy.server_close()
        origin.server_close()

    assert content_type.startswith("text/html")
    assert b"origin" in content
    assert _ProxyHandler.seen == [], (
        "HTTP_PROXY rerouted the pinned link-preview fetch to an unvetted proxy"
    )
    assert len(_OriginHandler.seen) == 1, (
        "pinned link-preview fetch did not reach the SSRF-approved address"
    )
    path, headers = _OriginHandler.seen[0]
    assert path == "/page"
    assert headers.get("Host") == f"public.example:{origin.server_port}"
