import asyncio
import builtins
import os

from starlette.requests import Request

from src.api.routes.admin import ui as ui_routes


def _request():
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/admin/static/favicon.svg",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class TestFaviconCache:
    def test_icon_read_once_until_mtime_changes(self, tmp_path, monkeypatch):
        icon = tmp_path / "favicon.svg"
        icon.write_bytes(b"<svg>v1</svg>")
        monkeypatch.setattr(ui_routes, "check_host_restriction", lambda request: None)
        monkeypatch.setattr(ui_routes, "_admin_static_path", lambda *parts: icon)
        monkeypatch.setattr(
            ui_routes,
            "_ADMIN_FAVICON_CACHE",
            {"signature": None, "content": b""},
        )

        real_open = builtins.open
        opened = []

        def counting_open(file, *args, **kwargs):
            if str(file) == str(icon):
                opened.append(str(file))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", counting_open)
        req = _request()
        first = asyncio.run(ui_routes.admin_favicon(req))
        second = asyncio.run(ui_routes.admin_favicon(req))
        assert first.body == b"<svg>v1</svg>"
        assert second.body == b"<svg>v1</svg>"
        assert len(opened) == 1, "second request must be served from cache"

        before = icon.stat()
        icon.write_bytes(b"<svg>v2</svg>")
        os.utime(icon, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        third = asyncio.run(ui_routes.admin_favicon(req))
        assert third.body == b"<svg>v2</svg>"
        assert len(opened) == 2, "mtime change must force exactly one re-read"
