"""Regression tests for the on-disk OpenAPI schema cache.

FastAPI (>= 0.140) rebuilds the schema whenever the router's route-version
counter moves (``app._openapi_routes_version``). Loading a cached document into
``app.openapi_schema`` without also recording that counter makes the very first
``app.openapi()`` call regenerate the whole schema, so the disk cache never
actually saved any work. These tests pin that the loaded document is reused
without regeneration and that schema correctness is preserved.
"""

import os
import stat

import pytest
from fastapi import FastAPI

from src.api import openapi_cache


def _make_app():
    app = FastAPI(version="cache-test-1")

    @app.get("/ping")
    def ping():
        return {"ok": True}

    return app


@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PLEXICHAT_CACHE_DIR", str(tmp_path))
    return tmp_path


def test_loaded_schema_is_reused_without_regeneration(cache_dir, monkeypatch):
    first = _make_app()
    generated = first.openapi()
    assert first.openapi_schema is not None
    openapi_cache.save_cached_openapi(first)

    second = _make_app()
    assert second.openapi_schema is None
    assert openapi_cache.load_cached_openapi(second) is True

    import fastapi.applications as fa

    def _boom(*args, **kwargs):
        raise AssertionError("OpenAPI schema was regenerated despite a cache hit")

    monkeypatch.setattr(fa, "get_openapi", _boom)

    result = second.openapi()
    # No regeneration: the loaded object is returned verbatim and still valid.
    assert result is second.openapi_schema
    assert result == generated
    assert "paths" in result
    assert "/ping" in result["paths"]


def test_load_records_current_routes_version(cache_dir):
    first = _make_app()
    first.openapi()
    openapi_cache.save_cached_openapi(first)

    fresh = _make_app()
    assert getattr(fresh, "_openapi_routes_version", None) is None
    assert openapi_cache.load_cached_openapi(fresh) is True
    assert fresh._openapi_routes_version == fresh.router._get_routes_version()


def test_cache_miss_when_route_set_changes(cache_dir):
    first = _make_app()
    first.openapi()
    openapi_cache.save_cached_openapi(first)

    # A different route set changes the cache key -> genuine miss.
    other = FastAPI(version="cache-test-1")

    @other.get("/other")
    def other_route():
        return {}

    assert openapi_cache.load_cached_openapi(other) is False
    assert other.openapi_schema is None


def _saved(app):
    app.openapi()
    openapi_cache.save_cached_openapi(app)
    return openapi_cache._cache_path(app)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_save_creates_private_dir_and_file(cache_dir, monkeypatch):
    nested = cache_dir / "nested"
    monkeypatch.setenv("PLEXICHAT_CACHE_DIR", str(nested))

    path = _saved(_make_app())

    assert path.is_file()
    assert stat.S_IMODE(os.stat(nested).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_existing_loose_dir_is_tightened(cache_dir):
    os.chmod(cache_dir, 0o755)

    _saved(_make_app())

    assert stat.S_IMODE(os.stat(cache_dir).st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX")
def test_save_does_not_write_through_symlinks(cache_dir):
    app = _make_app()
    app.openapi()
    victim = cache_dir / "victim.txt"
    victim.write_text("untouched")
    path = openapi_cache._cache_path(app)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The legacy fixed temp name and the final cache path are both planted
    # as symlinks; neither write may follow them.
    path.with_suffix(".tmp").symlink_to(victim)
    path.symlink_to(victim)

    openapi_cache.save_cached_openapi(app)

    assert victim.read_text() == "untouched"
    assert path.is_file() and not path.is_symlink()
    assert openapi_cache.load_cached_openapi(_make_app()) is True


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX")
def test_load_refuses_symlinked_cache(cache_dir):
    path = _saved(_make_app())
    real = cache_dir / "real.json"
    path.rename(real)
    path.symlink_to(real)

    assert openapi_cache.load_cached_openapi(_make_app()) is False


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX")
def test_save_refuses_symlinked_cache_dir(cache_dir, monkeypatch):
    real = cache_dir / "real"
    real.mkdir()
    link = cache_dir / "link"
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv("PLEXICHAT_CACHE_DIR", str(link))

    _saved(_make_app())

    assert list(real.iterdir()) == []


def test_save_cleans_temp_file_when_replace_fails(cache_dir, monkeypatch):
    app = _make_app()
    app.openapi()

    def _fail_replace(*args, **kwargs):
        raise OSError("replace failed")

    monkeypatch.setattr(openapi_cache.os, "replace", _fail_replace)

    openapi_cache.save_cached_openapi(app)

    leftovers = [p for p in cache_dir.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
    assert not openapi_cache._cache_path(app).exists()
