"""Bounded work: load_admin_template stats its template only once per render.

Pre-fix every admin page render paid two os.stat calls on the same template
file: Path.is_file() for the regular-file gate, then Path.stat() for the size
cap and mtime cache signature. One stat must serve all three decisions.
"""

from __future__ import annotations

import os
import pathlib
import stat as stat_module
import types

import pytest

from src.api.routes.admin import utils as admin_utils

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _isolated_template_cache():
    cache = getattr(admin_utils, "_ADMIN_TEMPLATE_CACHE", None)
    if cache is not None:
        cache.clear()
    yield
    if cache is not None:
        cache.clear()


def _template_target(name):
    """Mirror safe_join()'s resolved path so the stat counter is exact."""
    root = (
        pathlib.Path(admin_utils.__file__).resolve().parent.parent.parent
        / "templates"
        / "admin"
    )
    base_resolved = os.path.realpath(str(root))
    return os.path.realpath(os.path.join(base_resolved, name))


def test_admin_template_stats_template_once():
    """A single render must stat the template exactly once, not twice."""
    name = "login.html"
    target = _template_target(name)
    real_stat = os.stat
    counted = []

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == target:
                counted.append(target)
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    os.stat = counting_stat
    try:
        page = admin_utils.load_admin_template(name, csp_nonce="n-once")
    finally:
        os.stat = real_stat

    assert "<h1>Template Error</h1>" not in page
    assert "n-once" in page
    # Pre-fix: is_file() + stat() = 2 real stats on this one template path.
    assert len(counted) == 1, (
        "load_admin_template stat'd its template %d times in one render; "
        "reuse one stat for the gate, size cap and cache signature"
        % len(counted)
    )


def test_admin_template_size_cap_uses_the_same_single_stat(monkeypatch):
    """Value guard: the one stat still drives the regular-file gate and cap."""
    real_stat = pathlib.Path.stat
    calls = []

    def fake_stat(self, *args, **kwargs):
        calls.append(str(self))
        return types.SimpleNamespace(
            st_mode=stat_module.S_IFREG,
            st_size=admin_utils._MAX_ADMIN_TEMPLATE_BYTES + 1,
            st_mtime_ns=1,
        )

    monkeypatch.setattr(pathlib.Path, "stat", fake_stat)
    page = admin_utils.load_admin_template("login.html")
    assert page == "<h1>Template Error</h1>"
    assert len(calls) == 1, (
        "size-cap path used %d stats; expected one shared stat" % len(calls)
    )
