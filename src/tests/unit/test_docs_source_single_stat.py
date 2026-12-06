"""A docs page request must resolve its markdown source only once.

``_serve_page`` computes the cache source key on EVERY request, including HTML
cache hits.  It resolves ``file_path`` once for the confinement check, then
resolves the very same (already-resolved) path a second time for that key.
Each ``Path.resolve()`` walks the path with ``os.lstat``, so one request pays
two metadata syscalls on the same file.  The second resolve is redundant: the
first result is already the canonical path used everywhere else in the
function.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from src.api.routes.docs.router.composer import DocsRouter


def _router(root: Path) -> DocsRouter:
    router = DocsRouter()
    router.DOCS_ROOT = root
    router._docs_cache = {}
    router._html_cache = {}
    return router


def _lstat_count_on(path: Path, call) -> list[str]:
    """Count ``os.lstat`` visits to exactly ``path`` during ``call``."""
    real_lstat = os.lstat
    hits: list[str] = []

    def counting_lstat(candidate, *args, **kwargs):
        if str(candidate) == str(path):
            hits.append(str(candidate))
        return real_lstat(candidate, *args, **kwargs)

    os.lstat = counting_lstat
    try:
        call()
    finally:
        os.lstat = real_lstat
    return hits


async def _serve(router: DocsRouter, source: Path) -> None:
    response = await router._serve_page(
        request=None,
        file_path=source,
        title="Page",
        current_path="/page",
    )
    assert response.status_code == 200


def test_serve_page_stats_source_once(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    root.mkdir()
    source = root / "page.md"
    source.write_text("# Title\n\nBody text.\n", encoding="utf-8")
    router = _router(root)
    router.clear_docs_cache()

    hits = _lstat_count_on(source, lambda: asyncio.run(_serve(router, source)))

    assert len(hits) == 1, (
        f"_serve_page lstat'd its markdown source {len(hits)} times in one "
        "request; reuse the single resolved path for the cache source key"
    )


def test_serve_page_stats_source_once_on_html_cache_hit(tmp_path: Path) -> None:
    """The redundant stat is paid on cache hits too -- pin that hot path."""
    root = tmp_path / "docs"
    root.mkdir()
    source = root / "page.md"
    source.write_text("# Title\n\nCached body.\n", encoding="utf-8")
    router = _router(root)
    router.clear_docs_cache()
    asyncio.run(_serve(router, source))  # warm the HTML cache

    hits = _lstat_count_on(source, lambda: asyncio.run(_serve(router, source)))

    assert len(hits) == 1, (
        f"HTML cache hit still lstat'd the source {len(hits)} times; "
        "the source key must reuse one resolution"
    )
