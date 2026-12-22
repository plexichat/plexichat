"""The uvicorn transport must bound WebSocket messages at the gateway limit.

uvicorn assembles a complete WebSocket message -- and queues up to
``ws_max_queue`` of them -- before the ASGI app can inspect anything, so the
gateway's own frame guard only rejects an oversized message after the bytes
are already buffered. Its default ceiling is 16 MiB while the gateway's is at
most 256 KiB. These tests pin the server configuration to the gateway's
configured, hard-clamped limit so the transport refuses the message first.
"""

from __future__ import annotations

from types import SimpleNamespace

from src.api.websocket.boundaries import MAX_FRAME_BYTES
from src.api.websocket.frames import inbound_frame_limit
from src.server import lifecycle
from src.server.lifecycle import PlexichatServer, _gateway_ws_max_size


class _DummyServer:
    should_exit = False

    def run(self) -> None:
        pass


def test_transport_limit_is_the_gateway_frame_limit() -> None:
    assert _gateway_ws_max_size() == inbound_frame_limit()
    assert _gateway_ws_max_size() <= MAX_FRAME_BYTES


def test_transport_limit_stays_at_the_hard_cap(monkeypatch) -> None:
    import src.api.websocket.compression as compression

    monkeypatch.setattr(
        compression,
        "_get_limits",
        lambda: (MAX_FRAME_BYTES * 4, MAX_FRAME_BYTES * 4),
    )
    assert _gateway_ws_max_size() == MAX_FRAME_BYTES


def test_run_configures_uvicorn_with_the_gateway_ws_limit(monkeypatch) -> None:
    captured = {}

    class _Config:
        def __init__(self, app, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr("uvicorn.Config", _Config)
    monkeypatch.setattr(
        lifecycle, "_build_uvicorn_server", lambda cfg, owner: _DummyServer()
    )
    monkeypatch.setattr(lifecycle.signal, "signal", lambda *args: None)
    monkeypatch.setattr(
        lifecycle,
        "config",
        SimpleNamespace(
            get=lambda key, default=None: {
                "server": {"host": "127.0.0.1", "port": 1234},
                "tls": {},
                "logging": {"level": "info"},
                "api": {},
            }.get(key, default)
        ),
    )
    server = PlexichatServer()
    server.app = object()
    monkeypatch.setattr(server, "cleanup", lambda: None)

    assert server.run(host="127.0.0.1", port=1234) is False
    # Never the uvicorn 16 MiB default: the app-level guard would only run
    # after the transport buffered the message.
    assert captured["ws_max_size"] == _gateway_ws_max_size()
    assert captured["ws_max_size"] <= MAX_FRAME_BYTES
