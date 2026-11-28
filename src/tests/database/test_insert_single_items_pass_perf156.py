"""INSERT builder must walk its data mapping exactly once (PERF-156)."""

from src.core.database.builder.base import Parameter
from src.core.database.builder.insert import InsertQuery


class CountingDict(dict):
    """Dict that records which iteration/lookup API the builder uses."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.keys_calls = 0
        self.items_calls = 0
        self.getitem_calls = 0

    def keys(self):
        self.keys_calls += 1
        return super().keys()

    def items(self):
        self.items_calls += 1
        return super().items()

    def __getitem__(self, key):
        self.getitem_calls += 1
        return super().__getitem__(key)


def test_insert_build_uses_one_items_pass():
    data = CountingDict([("zebra", 1), ("alpha", "two"), ("middle", None)])
    sql, params = InsertQuery(None, "users", data).build()

    assert data.items_calls == 1
    assert data.keys_calls == 0
    assert data.getitem_calls == 0

    assert sql == "INSERT INTO users (zebra, alpha, middle) VALUES (?, ?, ?)"
    assert [p.value for p in params] == [1, "two", None]
    assert all(isinstance(p, Parameter) for p in params)
