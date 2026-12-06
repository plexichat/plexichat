#!/usr/bin/env python3
"""Verify this node's config matches the fleet's authoritative snapshot.

Deploy-time companion to check_config_drift.py. When ``application.config_source``
is ``valkey`` (or ``--source valkey``), one node publishes the resolved config
to Valkey as a signed snapshot + sha256 sidecar (see
``utils.config.snapshot``); every node must match it. This tool fails if the
local file's canonical sha differs from the snapshot sha, so a node with a
divergent file is caught before it serves different config.

Usage::

    python .ci/tooling/check_config_nodes.py [config/config.yaml] [--source valkey]
"""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (str(_REPO_ROOT), str(_REPO_ROOT / "src"), str(_REPO_ROOT / "src" / "utils")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import yaml  # noqa: E402

from utils.config.snapshot import config_sha256, fetch_snapshot  # noqa: E402


def main(argv: list[str]) -> int:
    args = argv[1:]
    source = "valkey"
    positional: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--source":
            source = args[i + 1]
            i += 2
            continue
        positional.append(args[i])
        i += 1

    target = (
        Path(positional[0]) if positional else _REPO_ROOT / "config" / "config.yaml"
    )
    if not target.is_file():
        print(f"config nodes: local config not found: {target}", file=sys.stderr)
        return 2
    with open(target, "rb") as handle:
        raw = handle.read()
    if not raw.strip():
        print(f"config nodes: {target} is empty", file=sys.stderr)
        return 2
    local = yaml.safe_load(raw) or {}
    local_sha = config_sha256(local)

    if source != "valkey":
        print(f"config nodes: unknown source {source!r}", file=sys.stderr)
        return 2

    from src.core.database import get_valkey_client, valkey_available

    if not valkey_available():
        print("config nodes: Valkey unavailable; cannot verify fleet equality")
        return 2
    client = get_valkey_client()
    if client is None:
        print("config nodes: no Valkey client", file=sys.stderr)
        return 2
    snapshot = fetch_snapshot(client)
    if snapshot is None:
        print("config nodes: no authoritative snapshot published yet")
        return 2
    if snapshot.sha != local_sha:
        print(
            "config nodes: MISMATCH\n"
            f"  snapshot v{snapshot.version} sha={snapshot.sha}\n"
            f"  local            sha={local_sha}",
            file=sys.stderr,
        )
        return 1
    print(f"config nodes: OK (snapshot v{snapshot.version}, sha={local_sha[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
