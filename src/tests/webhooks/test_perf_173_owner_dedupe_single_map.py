"""PERF-173: owner-id de-duplication builds one membership map, not a rescan.

`load_active_webhook_owner_ids` runs once per webhook delivery batch with the
batch's creator ids. Its former `key not in keys` membership test rescanned a
growing list once per id (quadratic in batch width). These tests count id
equality comparisons (a direct proxy for list scans) and assert exact values
and chunk counts -- no timing.
"""

from src.core.webhooks.manager.crud import load_active_webhook_owner_ids


class _ProbeId:
    """Hashable id that records equality comparisons (the scan's cost)."""

    eq_calls = 0

    def __init__(self, value: int) -> None:
        self.value = value

    def __hash__(self) -> int:
        return self.value  # distinct, collision-free for the test range

    def __eq__(self, other: object) -> bool:
        type(self).eq_calls += 1
        return isinstance(other, _ProbeId) and self.value == other.value


class _DB:
    def __init__(self, active_ids) -> None:
        self.active_ids = set(active_ids)
        self.calls = []
        self.params = []

    def fetch_all(self, sql, params=None):
        self.calls.append(sql)
        self.params.append(tuple(params or ()))
        rows = []
        for pid in params or ():
            value = getattr(pid, "value", pid)
            if value in self.active_ids:
                rows.append(
                    {"account_locked": 0, "deletion_status": "active", "id": value}
                )
        return rows


def test_owner_dedupe_single_map_no_linear_rescan():
    n = 1200
    ids = [_ProbeId(i) for i in range(n)]
    ids.extend(_ProbeId(i) for i in range(0, n, 3))  # duplicates: first wins
    _ProbeId.eq_calls = 0
    db = _DB(range(0, n, 2))

    active = load_active_webhook_owner_ids(db, ids)

    # A dict map confirms each of the 400 repeated keys once (O(n)); the old
    # list scan performed ~n**2/2 (~720k) equality comparisons for this input.
    assert _ProbeId.eq_calls <= n
    assert active == set(range(0, n, 2))
    assert len(db.calls) == 3
    assert [len(p) for p in db.params] == [500, 500, 200]
    flat = [pid.value for chunk in db.params for pid in chunk]
    assert flat == list(range(n))  # exact first-occurrence order preserved


def test_owner_dedupe_first_occurrence_and_coercion():
    db = _DB([7, 8])
    active = load_active_webhook_owner_ids(db, ["7", 7, "8", 8, "bad", "bad"])
    assert active == {7, 8}
    assert db.params == [(7, 8, "bad")]
