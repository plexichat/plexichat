"""A /robots.txt request must lstat the shipped asset exactly once.

``_resolve_robots_txt`` used to resolve the same robots.txt candidate twice:
``safe_join`` canonicalises it with ``os.path.realpath`` (an ``os.lstat`` walk)
and the confinement check then called ``Path.resolve()`` on that already
canonical path (another ``os.lstat`` walk).  This bounded-work test asserts a
single metadata visit to the asset while still serving the real file.
"""

from __future__ import annotations

import os
from pathlib import Path

from src.api.routes import help as help_routes


def test_robots_txt_asset_is_resolved_once_per_request() -> None:
    module = Path(help_routes.__file__).resolve()
    candidate = module.parent.parent.parent.parent / "static" / "robots.txt"
    target = str(candidate)

    real_lstat = os.lstat
    hits: list[str] = []

    def counting_lstat(path, *args, **kwargs):
        if str(path) == target:
            hits.append(str(path))
        return real_lstat(path, *args, **kwargs)

    os.lstat = counting_lstat
    try:
        served = help_routes._resolve_robots_txt()
    finally:
        os.lstat = real_lstat

    assert served is not None, "shipped robots.txt must still be served"
    assert len(hits) == 1, (
        f"_resolve_robots_txt lstat'd {candidate} {len(hits)} times in one "
        "request; reuse the canonical path returned by safe_join"
    )
