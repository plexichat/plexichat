"""The registry guard reports only entries a test added and did not release."""

from src.tests._conftest.registry_isolation import _new_entries


def test_new_entries_reports_only_entries_added_during_the_test():
    first, second = object(), object()
    assert _new_entries({first: 0.0}, {first: 0.0, second: 0.0}) == [second]


def test_new_entries_is_empty_when_the_test_released_what_it_claimed():
    first = object()
    assert _new_entries({first: 0.0}, {first: 0.0}) == []
    # Claimed and released: the after registry no longer has the entry.
    assert _new_entries({first: 0.0}, {}) == []
