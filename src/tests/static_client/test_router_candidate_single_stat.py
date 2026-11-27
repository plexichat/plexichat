"""A static-asset path resolution must stat its candidate path only once.

``StaticClientMiddleware._resolve`` used to call ``Path.is_file()`` and then
``Path.is_dir()`` on the very same resolved candidate path. Both go through
``os.stat``, so every asset request whose candidate was a directory (or that
missed entirely and fell through to SPA handling) paid two metadata syscalls
for one path and could observe two different snapshots if it was replaced
between the calls. One stat must serve both checks.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from src.static_client.router import StaticClientMiddleware


class _FakeRouter:
    """Minimal ``self`` for the unbound ``_resolve`` call under test."""

    _spa_matchers: list = []

    def _classify(self, file_path: Path):
        return file_path


def _count_stats_on(target: Path, monkeypatch):
    real_stat = os.stat
    hits: list[str] = []

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == os.fspath(target):
                hits.append(os.fspath(target))
        except (TypeError, ValueError):
            pass
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    return hits


def _resolve(root: Path, path: str):
    return StaticClientMiddleware._resolve(_FakeRouter(), root, path)


def test_directory_candidate_is_stat_once(tmp_path, monkeypatch):
    sub = tmp_path / "assets"
    sub.mkdir()
    index = sub / "index.html"
    index.write_text("ok")
    hits = _count_stats_on(sub, monkeypatch)

    assert _resolve(tmp_path, "/assets/") == index
    assert len(hits) == 1, (
        f"directory candidate stat'd {len(hits)} times; reuse one stat for the "
        "file gate and the directory check"
    )


def test_file_candidate_is_stat_once(tmp_path, monkeypatch):
    asset = tmp_path / "app.js"
    asset.write_text("console.log(1)")
    hits = _count_stats_on(asset, monkeypatch)

    assert _resolve(tmp_path, "/app.js") == asset
    assert len(hits) == 1, (
        f"file candidate stat'd {len(hits)} times; one probe suffices"
    )


def test_missing_candidate_is_stat_once(tmp_path, monkeypatch):
    missing = tmp_path / "not-there"
    hits = _count_stats_on(missing, monkeypatch)

    assert _resolve(tmp_path, "/not-there") is None
    assert len(hits) == 1, (
        f"missing candidate stat'd {len(hits)} times; one probe suffices"
    )
