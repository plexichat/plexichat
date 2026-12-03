"""Guard: static admin templates are read from disk at most once per mtime.

``load_admin_template`` renders an admin page on every request. The raw
template (~112 KB for dashboard.html) is static at runtime and used to be
re-read from disk on every render, unlike every sibling static asset (favicon,
stylesheet, chart bundle and dashboard JS), which is cached by mtime. The fix
caches the raw text by (path, mtime_ns) and keeps only the per-request CSP
nonce / version substitution outside the cached value.

A bounded-work test asserts that repeated renders of the same template perform
no additional file reads, while still stamping a fresh nonce into each page.
The cache is bounded by the allowlist and re-reads after an mtime change.
"""

from __future__ import annotations

import pathlib

import pytest

from src.api.routes.admin import utils as admin_utils

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _isolated_template_cache():
    """Leave no cached template behind for unrelated admin tests."""
    cache = getattr(admin_utils, "_ADMIN_TEMPLATE_CACHE", None)
    if cache is not None:
        cache.clear()
    yield
    if cache is not None:
        cache.clear()


def _fresh_cache() -> None:
    # ``getattr`` keeps the bounded-work assertion meaningful against the
    # uncached implementation: it then counts real disk reads instead of
    # failing early on a missing attribute.
    cache = getattr(admin_utils, "_ADMIN_TEMPLATE_CACHE", None)
    if cache is not None:
        cache.clear()


def test_repeated_admin_template_renders_read_from_disk_once() -> None:
    """Bounded work: N renders of one template cause exactly one file read."""
    _fresh_cache()

    # First render is a cold miss and must read the template from disk.
    first = admin_utils.load_admin_template("dashboard.html", csp_nonce="warmup")
    assert "{{ csp_nonce }}" not in first
    assert "warmup" in first

    real_read_text = pathlib.Path.read_text
    reads: list[str] = []

    def counting_read_text(self, *args, **kwargs):
        reads.append(str(self))
        return real_read_text(self, *args, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pathlib.Path, "read_text", counting_read_text)
        pages = [
            admin_utils.load_admin_template("dashboard.html", csp_nonce=f"n{i}")
            for i in range(4)
        ]

    assert reads == [], f"template re-read from disk on cached renders: {reads}"
    for i, page in enumerate(pages):
        assert f"n{i}" in page
        assert "warmup" not in page


def test_admin_template_cache_bounded_by_allowlist() -> None:
    """The cache holds at most one entry per allowlisted template."""
    _fresh_cache()
    for name in admin_utils._ADMIN_ALLOWED_TEMPLATES:
        admin_utils.load_admin_template(name)
    assert len(admin_utils._ADMIN_TEMPLATE_CACHE) <= len(
        admin_utils._ADMIN_ALLOWED_TEMPLATES
    )


def test_admin_template_reread_after_mtime_change() -> None:
    """A changed on-disk mtime invalidates the cached template text."""
    _fresh_cache()
    admin_utils.load_admin_template("login.html", csp_nonce="one")
    key = "login.html"
    signature, cached_text = admin_utils._ADMIN_TEMPLATE_CACHE[key]

    # Simulate the file changing on disk without touching the real checkout.
    admin_utils._ADMIN_TEMPLATE_CACHE[key] = (
        (signature[0], signature[1] + 1),
        cached_text,
    )

    real_read_text = pathlib.Path.read_text
    reads: list[str] = []

    def counting_read_text(self, *args, **kwargs):
        reads.append(str(self))
        return real_read_text(self, *args, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pathlib.Path, "read_text", counting_read_text)
        page = admin_utils.load_admin_template("login.html", csp_nonce="two")

    assert len(reads) == 1, f"expected one re-read after mtime change, got {reads}"
    assert "two" in page
