"""Row column positions come from one first-index map, not repeated scans.

``_row_get`` runs for every field of every row in the account-reaper/DSAR
anonymization sweep. It used to do ``key in columns`` followed by
``columns.index(key)`` -- two linear scans of the same sequence per field.
Positions are now read from a single ``enumerate`` pass cached per column
tuple. The assertions below are call-count and value checks only; no timing.
"""

import pytest

from src.core.artifacts import privacy

pytestmark = pytest.mark.unit


class _CountingTuple(tuple):
    """Tuple that records membership and ``index`` linear scans."""

    def __init__(self, *args, **kwargs):
        super().__init__()
        self.contains_calls = 0
        self.index_calls = 0

    def __contains__(self, item):
        self.contains_calls += 1
        return super().__contains__(item)

    def index(self, value, start=0, stop=None):
        self.index_calls += 1
        if stop is None:
            return super().index(value, start)
        return super().index(value, start, stop)


def test_row_get_reads_positions_without_linear_scans():
    """Repeated lookups reuse one built map and never scan the columns."""
    columns = _CountingTuple(("perf167_first", "perf167_second"))
    row = (11, 22)
    before = privacy._column_positions.cache_info().misses

    assert privacy._row_get(row, "perf167_first", columns=columns) == 11
    assert privacy._row_get(row, "perf167_second", columns=columns) == 22
    assert privacy._row_get(row, "perf167_missing", default="X", columns=columns) == "X"

    after = privacy._column_positions.cache_info().misses
    assert after - before == 1  # one enumerate pass for all three lookups
    assert columns.contains_calls == 0
    assert columns.index_calls == 0


def test_duplicate_column_names_keep_first_index():
    """``list.index`` semantics: the first occurrence wins, not the last."""
    columns = ("perf167_dup", "perf167_dup", "perf167_tail")
    row = ("first", "second", "third")

    assert privacy._column_positions(columns) == {
        "perf167_dup": 0,
        "perf167_tail": 2,
    }
    assert privacy._row_get(row, "perf167_dup", columns=columns) == "first"
    assert privacy._row_get(row, "perf167_tail", columns=columns) == "third"


def test_cached_map_matches_legacy_index_positions():
    """Both module column tuples map exactly where ``.index`` used to."""
    for columns in (privacy._OWNED_ARTIFACT_COLUMNS, privacy._VOICE_CALL_COLUMNS):
        mapped = privacy._column_positions(columns)
        assert mapped == {name: columns.index(name) for name in columns}
        assert privacy._column_positions(columns) is mapped  # cached, one build
    # A position beyond a short tuple still yields the caller's default.
    assert (
        privacy._row_get(
            ("only",), "consented_participants", columns=privacy._VOICE_CALL_COLUMNS
        )
        is None
    )
