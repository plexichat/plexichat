"""PERF-ZA119: a bounded workspace style is serialized once, not twice.

``bound_workspace_json`` computes the exact compact JSON that PlexiSum's
``_json`` helper persists. The size gate and the write path must share that one
derivation instead of paying for a full second serialization of the same
(potentially large) cell style on every request.
"""

import json

from src.core.suite.boundaries import bound_workspace_json
from src.core.suite.sum.manager_base import SumManagerBase


def test_workspace_style_uses_single_serialization():
    style = {
        "bold": True,
        "fill": {"color": "#AABBCC", "pattern": "solid"},
        "border": {"top": {"style": "thin", "color": "#000000"}},
        "font": {"name": "Inter", "size": 11, "italic": False},
        "alignment": {"horizontal": "left", "vertical": "center"},
    }
    canonical = json.dumps(style, separators=(",", ":"))
    real_dumps = json.dumps
    calls = []

    def counting_dumps(*args, **kwargs):
        calls.append((args, kwargs))
        return real_dumps(*args, **kwargs)

    import src.core.suite.boundaries as boundaries
    import src.core.suite.sum.manager_base as manager_base

    boundaries.json.dumps = counting_dumps
    try:
        bounded = bound_workspace_json(style, field="cell style")
        persisted = SumManagerBase._json(bounded)
    finally:
        boundaries.json.dumps = real_dumps

    # The persisted bytes must be the identical compact form the gate measured.
    assert persisted == canonical
    style_dumps = [c for c in calls if c[0] and c[0][0] == style]
    assert len(style_dumps) == 1, (
        "bounded style serialized %d times (expected exactly once)" % len(style_dumps)
    )
