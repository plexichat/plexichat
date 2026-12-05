"""Guard: the leetspeak/confusables fold map is hoisted off the normalize path.

``BlacklistManager._normalize`` runs on the registration and profile-update
paths (once for every literal pattern when the plan is built, and once per
username check). It used to rebuild the same 17-entry ``confusables`` dict on
every call -- a pure invariant that compiled to a ``BUILD_MAP`` plus 17
``MAP_ADD`` opcodes each time. The mapping never changes at runtime, so it now
lives in one immutable module-level constant and the hot path only performs a
``.get`` lookup.

The mapping is unchanged, so a leetspeak-obfuscated banned term still folds to
the same string and is still rejected (fail closed).
"""

import dis
from typing import Any, Dict, List

from src.core.auth import blacklist as blacklist_mod
from src.core.auth.blacklist import BlacklistManager

_MAP_BUILD_OPS = frozenset({"BUILD_MAP", "BUILD_CONST_KEY_MAP", "MAP_ADD"})

_EXPECTED_CONFUSABLES = {
    "@": "a",
    "4": "a",
    "8": "b",
    "(": "c",
    "3": "e",
    "6": "g",
    "1": "i",
    "!": "i",
    "|": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
    "\\": "v",
    "vv": "w",
    "2": "z",
}


def _count_map_builds(func) -> int:
    return sum(
        1 for instr in dis.get_instructions(func) if instr.opname in _MAP_BUILD_OPS
    )


class _CountingDB:
    def __init__(self, rows: List[Dict[str, Any]]) -> None:
        self.rows = rows

    def fetch_all(self, query: str, params=()) -> List[Dict[str, Any]]:
        assert "username_blacklist" in query
        return [dict(row) for row in self.rows]

    def execute(self, query: str, params=()) -> None:
        raise AssertionError("no writes expected in this test")


def _rows(*patterns: str) -> List[Dict[str, Any]]:
    return [
        {
            "id": i + 1,
            "pattern": pattern,
            "is_regex": 0,
            "reason": f"reason-{i}",
            "created_by": 1,
        }
        for i, pattern in enumerate(patterns)
    ]


def test_normalize_does_not_rebuild_confusables_dict_per_call():
    """No map-building opcode remains in the per-call normalization path."""
    builds = _count_map_builds(BlacklistManager._normalize)
    assert builds == 0, (
        "_normalize still rebuilds its confusables dict on every call "
        f"({builds} map-build bytecode instruction(s)); hoist it to a module "
        "constant"
    )


def test_confusables_is_a_module_level_constant():
    """The invariant fold map lives at module scope and keeps its vocabulary."""
    confusables = blacklist_mod._CONFUSABLES
    assert hasattr(confusables, "get")
    assert dict(confusables) == _EXPECTED_CONFUSABLES


def test_leetspeak_folding_still_blocks_obfuscated_terms():
    """Hoisting must not change matching: obfuscated banned terms fail closed."""
    manager = BlacklistManager(_CountingDB(_rows("p@ssw0rd", "4dm1n")))

    # Direct fold behaviour is unchanged.
    raw = BlacklistManager.__new__(BlacklistManager)
    assert raw._normalize("P@SSW0RD") == "password"
    assert raw._normalize("4dm1n") == "admin"
    assert raw._normalize("b.b.b") == "bbb"
    assert raw._normalize("") == ""

    # Both the literal and its leetspeak form are still rejected by the
    # blocklist now that the fold map is a shared module constant.
    assert manager.is_blocked("password")[0] is True
    assert manager.is_blocked("p@ssw0rd")[0] is True
    assert manager.is_blocked("4dm1n")[0] is True
    assert manager.is_blocked("ordinary_user")[0] is False
