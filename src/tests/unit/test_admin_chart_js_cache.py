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
            "path": "/api/v1/admin/static/chart.umd.min.js",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class TestChartJsBundleCache:
    def test_bundle_read_once_until_mtime_changes(self, tmp_path, monkeypatch):
        bundle = tmp_path / "chart.umd.min.js"
        bundle.write_bytes(b"/* chart v1 */")
        monkeypatch.setattr(ui_routes, "check_host_restriction", lambda request: None)
        monkeypatch.setattr(ui_routes, "_admin_static_path", lambda *parts: bundle)
        monkeypatch.setattr(
            ui_routes,
            "_ADMIN_CHART_JS_CACHE",
            {"signature": None, "content": b""},
        )

        real_open = builtins.open
        opened = []

        def counting_open(file, *args, **kwargs):
            if str(file) == str(bundle):
                opened.append(str(file))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", counting_open)
        req = _request()
        first = asyncio.run(ui_routes.admin_chart_js(req))
        second = asyncio.run(ui_routes.admin_chart_js(req))
        assert first.body == b"/* chart v1 */"
        assert second.body == b"/* chart v1 */"
        assert len(opened) == 1, "second request must be served from cache"

        before = bundle.stat()
        bundle.write_bytes(b"/* chart v2 */")
        os.utime(bundle, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        third = asyncio.run(ui_routes.admin_chart_js(req))
        assert third.body == b"/* chart v2 */"
        assert len(opened) == 2, "mtime change must force exactly one re-read"
