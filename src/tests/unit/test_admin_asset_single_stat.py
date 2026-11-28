"""Bounded work: admin static asset routes must stat each asset only once.

Pre-fix every bundled-asset route paid three syscalls on the same on-disk
file per request: ``Path.exists()`` for the existence gate, a ``Path.stat()``
inside ``_check_admin_asset_size`` for the size cap, and another
``Path.stat().st_mtime_ns`` for the cache signature. The signature was
recomputed even when the body came from the in-process cache. This test
counts real ``os.stat`` calls on the asset path and requires exactly one.
"""

import asyncio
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


def _assert_one_stat(
    tmp_path, monkeypatch, route, asset_name, cache_name, cache_content
):
    asset = tmp_path / asset_name
    asset.write_bytes(b"asset-v1")
    monkeypatch.setattr(ui_routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(ui_routes, "_admin_static_path", lambda *parts: asset)
    if cache_name is not None:
        monkeypatch.setattr(
            ui_routes, cache_name, {"signature": None, "content": cache_content}
        )

    req = _request()
    target = os.fspath(asset)
    real_stat = os.stat
    counted = []

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == target:
                counted.append(target)
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    # pathlib resolves os.stat at call time, so patching the shared module
    # counts Path.exists()/Path.stat() too. Restore immediately afterwards.
    os.stat = counting_stat
    try:
        response = asyncio.run(route(req))
    finally:
        os.stat = real_stat

    assert response.status_code == 200
    # Pre-fix: exists() + size-cap stat + mtime stat = 3 on this one path.
    # One stat must serve all three decisions.
    assert len(counted) == 1, (
        "%s stat'd its bundled asset %d times in one request; reuse one stat "
        "for existence, the size cap, and the cache signature"
        % (route.__name__, len(counted))
    )


def test_favicon_stats_asset_once(tmp_path, monkeypatch):
    _assert_one_stat(
        tmp_path,
        monkeypatch,
        ui_routes.admin_favicon,
        "favicon.svg",
        "_ADMIN_FAVICON_CACHE",
        b"",
    )


def test_chart_js_stats_asset_once(tmp_path, monkeypatch):
    _assert_one_stat(
        tmp_path,
        monkeypatch,
        ui_routes.admin_chart_js,
        "chart.umd.min.js",
        "_ADMIN_CHART_JS_CACHE",
        b"",
    )


def test_dashboard_css_stats_asset_once(tmp_path, monkeypatch):
    _assert_one_stat(
        tmp_path,
        monkeypatch,
        ui_routes.admin_dashboard_css,
        "dashboard.css",
        "_ADMIN_DASHBOARD_CSS_CACHE",
        "",
    )
