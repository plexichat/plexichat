#!/usr/bin/env python3
"""Fail if the committed config file drifts from the programmatic defaults.

The authoritative configuration is ``src/config_defaults.py``; ``config/config.yaml``
is a generated dump. When a new setting is added to the defaults but the dump is
not regenerated, operators reading the dump see a stale file and the unknown-key
validator can flag the *new* key as a typo in production.

This check compares the *structure* (key paths and value types) of the committed
file against the defaults — not the values, which legitimately differ (local
paths, generated secrets, the running version). It reports:

* keys present in the file but absent from the defaults (stale/typo);
* keys present in the defaults but absent from the file (not regenerated).

Run from the repo root::

    python .ci/tooling/check_config_drift.py [config/config.yaml]
"""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (str(_REPO_ROOT), str(_REPO_ROOT / "src"), str(_REPO_ROOT / "src" / "utils")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import yaml  # noqa: E402

from src.config_defaults import get_default_config  # noqa: E402
from src.config_schema import build_schema  # noqa: E402


def _structure(node: object, prefix: str = "") -> dict[str, str]:
    """Map dotted path -> 'dict' or the leaf type name."""
    out: dict[str, str] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                out[path] = "dict"
                out.update(_structure(value, path))
            else:
                out[path] = type(value).__name__ if value is not None else "any"
    return out


def main(argv: list[str]) -> int:
    target = Path(argv[1]) if len(argv) > 1 else _REPO_ROOT / "config" / "config.yaml"
    if not target.is_file():
        print(f"config drift: target not found: {target}", file=sys.stderr)
        return 2

    with open(target, "rb") as handle:
        raw = handle.read()
    if not raw.strip():
        print(f"config drift: {target} is empty", file=sys.stderr)
        return 2
    committed = yaml.safe_load(raw) or {}

    defaults = get_default_config()
    default_struct = _structure(defaults)
    committed_struct = _structure(committed)

    missing = sorted(set(default_struct) - set(committed_struct))
    stale = sorted(set(committed_struct) - set(default_struct))
    type_mismatch = sorted(
        path
        for path in set(default_struct) & set(committed_struct)
        if default_struct[path] != committed_struct[path]
        and "any" not in (default_struct[path], committed_struct[path])
    )

    problems = False
    if missing:
        problems = True
        print(f"config drift: {len(missing)} default key(s) missing from {target}:")
        for path in missing:
            print(f"  - {path}")
    if stale:
        problems = True
        print(f"config drift: {len(stale)} key(s) in {target} not in defaults:")
        for path in stale:
            print(f"  + {path}")
    if type_mismatch:
        problems = True
        print(f"config drift: {len(type_mismatch)} key(s) changed type:")
        for path in type_mismatch:
            print(
                f"  ~ {path}: default={default_struct[path]} file={committed_struct[path]}"
            )

    if problems:
        print(
            "\nRegenerate the dump with 'python main.py create-config' and review "
            "the diff, or update src/config_defaults.py.",
            file=sys.stderr,
        )
        return 1

    print(f"config drift: OK ({len(default_struct)} keys, structure matches defaults)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
