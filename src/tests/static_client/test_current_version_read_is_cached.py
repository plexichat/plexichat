"""The static-client version marker is read once on the per-request asset path."""

from __future__ import annotations

import pathlib
from pathlib import Path

from src.static_client import fetcher


def _clear_cache():
    """Tolerate the pre-fix module so the read-count assertion itself fails."""
    cache = getattr(fetcher, "_current_version_cache", None)
    if cache is not None:
        cache.clear()


def _write_marker(root: Path, tag: str) -> Path:
    marker = root / "current_version"
    marker.write_text(tag + "\n", encoding="utf-8")
    return marker


def test_current_version_marker_is_read_once(tmp_path: Path, monkeypatch):
    """Two consecutive reads of an unchanged marker need one real file read."""
    _clear_cache()
    marker = _write_marker(tmp_path, "1.0.0")

    real_read_text = pathlib.Path.read_text
    reads = []

    def counting_read_text(self, *args, **kwargs):
        if Path(self) == marker:
            reads.append(self)
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "read_text", counting_read_text)

    first = fetcher.read_current_version(tmp_path)
    second = fetcher.read_current_version(tmp_path)

    assert first == second == "1.0.0"
    assert len(reads) == 1, (
        f"current_version was read from disk {len(reads)} times for two "
        "consecutive lookups; the marker changes only on install and must "
        "be cached on the per-request static path"
    )


def test_current_version_cache_observes_marker_change(tmp_path: Path):
    """A new marker version must invalidate the memoized value."""
    _clear_cache()
    marker = _write_marker(tmp_path, "1.0.0")
    assert fetcher.read_current_version(tmp_path) == "1.0.0"

    marker.write_text("1.0.0a2\n", encoding="utf-8")
    assert fetcher.read_current_version(tmp_path) == "1.0.0a2"


def test_current_version_cache_is_bounded(tmp_path: Path, monkeypatch):
    """The cache is bounded to a fixed number of install roots."""
    _clear_cache()
    monkeypatch.setattr(fetcher, "_CURRENT_VERSION_CACHE_MAX", 2, raising=False)
    for i in range(5):
        root = tmp_path / f"install-{i}"
        root.mkdir()
        _write_marker(root, f"1.0.0a{i}")
        assert fetcher.read_current_version(root) == f"1.0.0a{i}"
    assert len(getattr(fetcher, "_current_version_cache", {})) <= 2
