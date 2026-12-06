"""Focused guard: relationship-page hydration id sets come from one pass."""

from src.api.routes.relationships.listing import _page_id_sets


class _CountingPage:
    """Iterable that counts full passes while yielding the original entries."""

    def __init__(self, entries):
        self._entries = entries
        self.iter_calls = 0

    def __iter__(self):
        self.iter_calls += 1
        return iter(self._entries)

    def __len__(self):
        return len(self._entries)


def test_page_id_sets_one_pass_matches_old_two_comprehensions():
    entries = [
        {"uid": 7, "status": "friend"},
        {"uid": 9, "status": "blocked"},
        {"uid": 7, "status": "pending_incoming"},
        {"uid": 3, "status": "pending_outgoing"},
        {"uid": 9, "status": "blocked"},
        {"uid": 5, "status": "friend"},
    ]
    page = _CountingPage(entries)

    all_user_ids, presence_ids = _page_id_sets(page)

    assert page.iter_calls == 1
    expected_all = {entry["uid"] for entry in entries}
    expected_presence = {
        entry["uid"] for entry in entries if entry["status"] != "blocked"
    }
    assert all_user_ids == expected_all
    assert presence_ids == expected_presence
    # list() order feeds the bulk lookups, so dedup/order must be identical.
    assert list(all_user_ids) == list(expected_all)
    assert list(presence_ids) == list(expected_presence)


def test_page_id_sets_empty_and_all_blocked_pages():
    empty = _CountingPage([])
    assert _page_id_sets(empty) == (set(), set())
    assert empty.iter_calls == 1

    blocked = _CountingPage([{"uid": 42, "status": "blocked"}])
    all_user_ids, presence_ids = _page_id_sets(blocked)
    assert blocked.iter_calls == 1
    assert all_user_ids == {42}
    assert presence_ids == set()
