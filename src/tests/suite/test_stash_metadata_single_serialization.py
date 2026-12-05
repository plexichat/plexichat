"""One PlexiStash create fully serializes its large metadata blob once.

``create_item`` used to encode the free-form metadata dict twice with the
same compact form: once in ``_bound_metadata`` for the 64 KB size gate and
again in ``_json`` for the persisted ``metadata_json`` column. The gate now
returns the serialized string and the write reuses it. This bounded-work test
counts whole-metadata serializations through one create and pins the throwaway
second pass at zero.
"""

import json

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = pytest.mark.unit


def _manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def test_create_item_serializes_large_metadata_once(
    db, two_users, server_manager, media_manager, monkeypatch
):
    owner, _ = two_users
    manager = _manager(db, server_manager, media_manager)
    # Four bounded 8192-char strings: ~32 KiB, under the 64 KB ceiling.
    metadata = {f"field{i}": "x" * 8192 for i in range(4)}

    real_dumps = json.dumps
    serialized = []

    def counting(obj, *args, **kwargs):
        if obj is metadata:
            serialized.append(obj)
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(json, "dumps", counting)

    item = manager.create_item(
        owner.id, item_type="note", title="Bounded", metadata=metadata
    )

    assert len(serialized) == 1, (
        "one stash create fully serialized the large metadata blob "
        f"{len(serialized)} time(s); the size gate and metadata_json write "
        "must share one derivation"
    )
    persisted = manager.get_item(owner.id, int(item["id"]))["metadata"]
    assert persisted == metadata
