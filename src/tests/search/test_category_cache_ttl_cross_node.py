"""Cross-node staleness bound for the discovery category cache.

``CategoryManager`` loaded ``search_categories`` once and served it for
the process lifetime. A category inserted/renamed/deleted on a peer
worker (seed, migration, operator write) was therefore invisible here:
``validate_category`` kept rejecting listings under the new category and
``get_all_categories`` kept serving the deleted row. These tests pin the
TTL bound (same 30s window as the server-icon payload cache): within one
window the warm copy is still served, past it the cache reloads.
"""

from __future__ import annotations

from src.core.search.discovery.categories import (
    CACHE_TTL_SECONDS,
    CategoryManager,
)
from src.core.search.exceptions import CategoryNotFoundError


class _FakeDB:
    """Mutable stand-in for the shared ``search_categories`` table."""

    def __init__(self, rows):
        self.rows = list(rows)
        self.category_loads = 0

    def fetch_all(self, sql, _params=None):
        if "search_categories" in sql:
            self.category_loads += 1
            return [dict(row) for row in self.rows]
        return []

    def fetch_one(self, _sql, _params=None):
        return {"count": 0}


def _row(category_id, name=None):
    return {
        "id": category_id,
        "name": name or category_id.title(),
        "description": None,
        "icon": None,
        "position": 0,
    }


def _manager(db):
    clock = {"now": 1000.0}
    mgr = CategoryManager(db, clock=lambda: clock["now"])
    return mgr, clock


def test_category_cache_ttl_is_bounded():
    assert CACHE_TTL_SECONDS == 30.0


def test_peer_category_insert_observed_within_one_ttl():
    db = _FakeDB([_row("gaming")])
    mgr, clock = _manager(db)

    assert [c.id for c in mgr.get_all_categories()] == ["gaming"]
    assert db.category_loads == 1

    # A peer worker seeds a new category; this node's warm copy is still
    # served inside the bound (the accepted one-window staleness).
    db.rows.append(_row("music"))
    clock["now"] += 1.0
    assert [c.id for c in mgr.get_all_categories()] == ["gaming"]
    assert db.category_loads == 1

    # Past the TTL the new row is loaded and validation accepts it.
    clock["now"] += CACHE_TTL_SECONDS
    assert [c.id for c in mgr.get_all_categories()] == ["gaming", "music"]
    assert mgr.validate_category("music") == "music"
    assert db.category_loads == 2


def test_peer_category_delete_and_rename_observed_after_ttl():
    db = _FakeDB([_row("gaming"), _row("music")])
    mgr, clock = _manager(db)
    mgr.get_all_categories()

    # Peer deletes one row and renames the other.
    db.rows = [_row("music", name="Tunes")]
    clock["now"] += CACHE_TTL_SECONDS + 1.0

    categories = mgr.get_all_categories()
    assert [c.id for c in categories] == ["music"]
    assert categories[0].name == "Tunes"
    # The deleted row no longer validates on this worker.
    try:
        mgr.validate_category("gaming")
    except CategoryNotFoundError:
        pass
    else:  # pragma: no cover - failure path
        raise AssertionError("deleted category still validated")


def test_invalidate_cache_still_forces_immediate_reload():
    db = _FakeDB([_row("gaming")])
    mgr, _clock = _manager(db)
    mgr.get_all_categories()

    db.rows.append(_row("music"))
    mgr.invalidate_cache()
    assert [c.id for c in mgr.get_all_categories()] == ["gaming", "music"]


def test_reload_preserves_refreshed_server_counts():
    db = _FakeDB([_row("gaming")])
    mgr, clock = _manager(db)
    mgr.get_all_categories()
    mgr.get_category("gaming").server_count = 7

    clock["now"] += CACHE_TTL_SECONDS + 1.0
    assert mgr.get_category("gaming").server_count == 7
