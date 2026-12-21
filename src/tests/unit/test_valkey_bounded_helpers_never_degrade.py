"""Structural guard: bounded Valkey readers can never silently degrade.

A bounded reader picks its paged command with ``getattr(client, "<method>",
None)`` and keeps a whole-collection read as the fallback branch. That made the
documented bound dead code when the production client lacked the method:
d05c8c92 found ``_bounded_registry_members`` falling back to a full SMEMBERS
because ``ValkeyClient`` had no ``sscan`` at all, so only the test doubles ever
exercised the bounded path.

This guard walks production source for every client probe of that shape and
requires the production ``ValkeyClient`` to implement it, so a future bounded
helper cannot be added against a method that only a test double has. The
detector is validated on synthetic sources before the real tree is trusted.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Mapping

import pytest

from src.core.database.valkey_client import ValkeyClient

pytestmark = [pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"

#: Receivers that stand for the Valkey client in production code: ``client``,
#: ``aclient``, ``valkey_client``, ``self._client``, ...
_CLIENTISH = re.compile(
    r"(^|_)(a?client|valkey|glide|kv|redis|store|cache)(_|$)", re.IGNORECASE
)


def _render(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        base = _render(expr.value)
        return f"{base}.{expr.attr}" if base else expr.attr
    return ""


def _client_probes(source: str) -> set[str]:
    """Method names probed on a client-like receiver with ``getattr``."""
    probes: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and len(node.args) >= 2):
            continue
        func = node.func
        if not (isinstance(func, ast.Name) and func.id == "getattr"):
            continue
        name = node.args[1]
        if (
            isinstance(name, ast.Constant)
            and isinstance(name.value, str)
            and _CLIENTISH.search(_render(node.args[0]))
        ):
            probes.add(name.value)
    return probes


def _probed_methods(sources: Mapping[str, str]) -> dict[str, set[str]]:
    """Probes per source that participates in a Valkey code path."""
    found: dict[str, set[str]] = {}
    for name, source in sources.items():
        if "valkey" not in source.lower():
            continue
        probes = _client_probes(source)
        if probes:
            found[name] = probes
    return found


def _production_sources() -> dict[str, str]:
    sources: dict[str, str] = {}
    for path in sorted(SRC.rglob("*.py")):
        if "tests" in path.parts:
            continue
        sources[str(path.relative_to(ROOT))] = path.read_text(encoding="utf-8")
    return sources


def _probes_by_file() -> dict[str, set[str]]:
    return _probed_methods(_production_sources())


def test_every_probed_client_method_exists_on_the_production_client():
    client = ValkeyClient()
    missing = [
        f"{path}: {name}"
        for path, probes in _probes_by_file().items()
        for name in sorted(probes)
        if not hasattr(client, name)
    ]

    # A bounded helper probing a method the production client lacks silently
    # takes its whole-collection fallback on every real deployment.
    assert missing == []


def test_bounded_readers_probe_only_production_methods():
    # The helpers that decide between a paged read and a whole-collection
    # fallback all live in Valkey code paths, so their probes are exactly the
    # ones the production surface must satisfy above. Pin the known ones too:
    # if a probe is renamed away from the client, the guard above would stop
    # covering it.
    probed = set().union(*_probes_by_file().values())

    assert {"sscan", "keys_page", "akeys_page", "smismember", "sismember"} <= probed


def test_detector_catches_the_historic_sscan_fallback():
    source = """
import src.core.database.valkey_client as valkey

def _bounded_registry_members(client, key):
    scan = getattr(client, "sscan", None)
    if not callable(scan):
        return set(client.smembers(key)), True
    return scan(key, 0), True
"""

    assert _client_probes(source) == {"sscan"}


def test_detector_ignores_probes_in_non_valkey_modules():
    sources = {
        "src/core/http.py": 'def f(client):\n    return getattr(client, "stream", None)\n',
        "src/core/valkey_use.py": (
            "import src.core.database.valkey_client as valkey\n"
            "def f(client):\n"
            '    return getattr(client, "sscan", None)\n'
        ),
    }

    assert _probed_methods(sources) == {"src/core/valkey_use.py": {"sscan"}}
