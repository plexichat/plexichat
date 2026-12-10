"""Pin the static router's filesystem confinement at ``_resolve``.

The middleware sits outside Authentication/RateLimit and serves files straight
from the active install root. ``current_install_path`` and the storage ``safe_join``
layer already confine their roots, but the router itself is the last boundary
between a request path and ``open()``. This test makes the two security-relevant
properties explicit:

* ``..`` and percent-encoded traversal can never escape the install root, even
  on servers that hand ``scope["path"]`` to the middleware without decoding it;
* a directory without ``index.html`` is a 404, never a directory listing.

Run with: pytest src/tests/static_client/test_router_path_confinement.py -q -n 0
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from src.static_client.config import StaticClientConfig
from src.static_client.router import StaticClientMiddleware

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _middleware(root: Path) -> StaticClientMiddleware:
    cfg = StaticClientConfig(spa_routes={})
    (root / "index.html").write_text("<html>ok</html>", encoding="utf-8")

    async def app(scope, receive, send):  # pragma: no cover - must not be reached
        raise AssertionError("downstream app must not be reached for static paths")

    mgr = SimpleNamespace(
        config=cfg,
        current_install_path=lambda: root.resolve(),
        current_version=lambda: "1.0.0",
    )
    return StaticClientMiddleware(app, mgr, cfg)


@pytest.mark.parametrize(
    "path",
    [
        # ASGI servers normally decode these before the middleware sees them,
        # but a proxy that forwards the raw path must be harmless too.
        "/../secret.txt",
        "/assets/../../secret.txt",
        "/%2e%2e/secret.txt",
        "/%2e%2e%2fsecret.txt",
        "/assets/%2e%2e%2f%2e%2e%2fsecret.txt",
        "/..%2fsecret.txt",
    ],
)
def test_resolve_never_serves_outside_install_root(tmp_path: Path, path: str) -> None:
    """A traversal path resolves to nothing outside the install root."""
    install = tmp_path / "client"
    install.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET", encoding="utf-8")
    mw = _middleware(install)

    resolved = mw._resolve(install.resolve(), path)
    assert resolved is None or resolved.file_path.is_relative_to(install.resolve())


def test_symlink_inside_root_cannot_escape(tmp_path: Path) -> None:
    """A symlinked directory inside the install root cannot leak outside files."""
    install = tmp_path / "client"
    install.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP SECRET", encoding="utf-8")
    try:
        (install / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")
    mw = _middleware(install)

    assert mw._resolve(install.resolve(), "/link/secret.txt") is None


def test_directory_without_index_is_not_listed(tmp_path: Path) -> None:
    """Directories are served only via index.html, never listed."""
    install = tmp_path / "client"
    install.mkdir()
    assets = install / "assets"
    assets.mkdir()
    (assets / "app-abc12345.js").write_text("console.log(1)", encoding="utf-8")
    mw = _middleware(install)

    assert mw._resolve(install.resolve(), "/assets") is None
    assert mw._resolve(install.resolve(), "/assets/") is None


def test_legitimate_file_inside_root_still_served(tmp_path: Path) -> None:
    """Confinement must not break normal in-root serving."""
    install = tmp_path / "client"
    install.mkdir()
    (install / "app-abc12345.js").write_text("console.log(1)", encoding="utf-8")
    mw = _middleware(install)

    resolved = mw._resolve(install.resolve(), "/app-abc12345.js")
    assert resolved is not None
    assert resolved.file_path == (install / "app-abc12345.js").resolve()


@pytest.mark.parametrize("request_path", ["/", "/sub", "/sub/", "/leak.html"])
def test_symlinked_target_cannot_escape(tmp_path: Path, request_path: str) -> None:
    """Every served path is realpath-confined, including implicit index.html.

    ``/`` and directory requests are served through ``<dir>/index.html``. That
    path used to be handed to ``_send_file`` without resolving it, so a
    symlinked index escaped the install root even though the directory that
    contains it was confined.
    """
    install = tmp_path / "client"
    install.mkdir()
    outside = tmp_path / "outside.html"
    outside.write_text("TOP SECRET", encoding="utf-8")
    mw = _middleware(install)
    try:
        (install / "index.html").unlink()
        (install / "index.html").symlink_to(outside)
        sub = install / "sub"
        sub.mkdir()
        (sub / "index.html").symlink_to(outside)
        (install / "leak.html").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    assert mw._resolve(install.resolve(), request_path) is None


def test_regular_index_html_still_served(tmp_path: Path) -> None:
    """Confining index.html must not break regular index serving."""
    install = tmp_path / "client"
    install.mkdir()
    mw = _middleware(install)
    sub = install / "sub"
    sub.mkdir()
    (sub / "index.html").write_text("<html>sub</html>", encoding="utf-8")

    root_index = mw._resolve(install.resolve(), "/")
    assert root_index is not None
    assert root_index.file_path == (install / "index.html").resolve()

    sub_index = mw._resolve(install.resolve(), "/sub/")
    assert sub_index is not None
    assert sub_index.file_path == (sub / "index.html").resolve()
