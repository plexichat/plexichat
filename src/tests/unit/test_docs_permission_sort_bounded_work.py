"""Dynamic permissions docs sort each category's permission list only once.

``get_permissions_docs_data`` used to call ``sorted(perms)`` twice per
category -- once for the ``count`` field and again for the ``permissions``
list -- on every docs render. This test pins the scalar sort count so the
optimisation cannot regress while keeping the rendered shape identical.
"""

import builtins

from src.api.routes.docs import dynamic


def _count_permission_list_sorts(monkeypatch):
    real_sorted = builtins.sorted
    calls = []

    def counting_sorted(iterable, *args, **kwargs):
        result = real_sorted(iterable, *args, **kwargs)
        if (
            isinstance(iterable, list)
            and iterable
            and all(isinstance(item, str) and "." in item for item in iterable)
        ):
            calls.append(result)
        return result

    monkeypatch.setattr(dynamic, "sorted", counting_sorted, raising=False)
    return calls


def test_permission_categories_sorted_once(monkeypatch):
    calls = _count_permission_list_sorts(monkeypatch)
    data = dynamic.get_permissions_docs_data()

    assert data["category_count"] > 0
    # One ordered list per category, not two sorts of the same permission list.
    assert len(calls) == data["category_count"]


def test_permission_docs_shape_unchanged(monkeypatch):
    from src.core.auth.permissions import get_permission_categories

    data = dynamic.get_permissions_docs_data()
    expected = {
        name: sorted(perms) for name, perms in get_permission_categories().items()
    }
    assert data["category_count"] == len(expected)
    assert data["permission_count"] == sum(len(p) for p in expected.values())
    for row in data["categories"]:
        assert row["permissions"] == expected[row["name"]]
        assert row["count"] == len(expected[row["name"]])
