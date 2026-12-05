"""Regression: bulk presence cache-miss tracking must not scan a list per hit.

``get_presences`` removes every cache hit from the list of requested ids. With
a linear ``list.remove`` per hit, a fully-cached roster of N members performs
O(N**2) element comparisons on the request path. The unresolved ids are now
tracked in a set and ``discard``ed in O(1).
"""

import ast
import inspect
import textwrap
from unittest.mock import patch

import src.core.presence.manager.presence as presence_module
from src.core.presence.models import UserStatus

N = 400


class CountingList(list):
    """A list whose ``remove`` counts the linear scan steps it performs."""

    scan_steps = 0

    def remove(self, value):
        for index, item in enumerate(self):
            type(self).scan_steps += 1
            if item == value:
                del self[index]
                return
        raise ValueError(value)


def _cached_roster(ids):
    # Reverse order: the worst case for front-to-back list.remove scans.
    return {
        uid: {"user_id": uid, "status": UserStatus.ONLINE.value}
        for uid in reversed(ids)
    }


def _manager():
    # The fully-cached path never touches the DB or config.
    obj = object.__new__(presence_module.PresenceMixin)
    obj._db = object()
    return obj


def test_cached_roster_does_not_scan_linearly():
    ids = list(range(1, N + 1))
    CountingList.scan_steps = 0

    with (
        patch.object(presence_module, "list", CountingList, create=True),
        patch(
            "src.core.database.cache.get_bulk_presence",
            return_value=_cached_roster(ids),
        ),
    ):
        result = _manager().get_presences(ids)

    assert [p.user_id for p in result] == ids
    # A set/dict based discard touches O(1) per cache hit; a linear
    # ``list.remove`` per hit costs ~N**2/2 scans for this reversed roster.
    assert CountingList.scan_steps <= 8 * N, (
        f"cache-miss tracking performed {CountingList.scan_steps} linear scan "
        f"steps for {N} cached users"
    )


def test_get_presences_has_no_list_remove_inside_a_loop():
    source = textwrap.dedent(
        inspect.getsource(presence_module.PresenceMixin.get_presences)
    )
    fn = ast.parse(source).body[0]
    loops = (
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
        ast.comprehension,
    )
    removals = []
    for loop in (n for n in ast.walk(fn) if isinstance(n, loops)):
        for node in ast.walk(loop):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "remove"
            ):
                removals.append(node.lineno)
    assert not removals, (
        f"linear list.remove inside get_presences loops at lines {removals}"
    )
    discards = [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "discard"
    ]
    assert discards, "get_presences must track cache misses with a set discard"
