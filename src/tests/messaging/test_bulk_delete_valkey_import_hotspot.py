"""PERF: bulk message deletion must not import get_valkey_client per message.

``EditDeleteMixin.delete_messages_bulk`` loops over up to
``BULK_DELETE_MAX_IDS`` (100) message ids on the high-volume bulk-delete API
route. Every iteration executed::

    from src.core.database import get_valkey_client as get_client

to evict the per-conversation ``recent_messages`` cache, paying one import
dispatch per deleted message. The module already imports from
``src.core.database`` at module scope (``cache_set``, ``cache_delete``), so
binding ``get_valkey_client`` there adds no new circular-import surface.

The test patches ``builtins.__import__`` (the exact hook ``IMPORT_NAME``
calls) and counts dispatches -- the deterministic technique used by the
sibling import-hotspot tests. It fails before the fix (one dispatch per
deleted message) and passes after (zero), while pinning cache-eviction
parity and proving a fresh module import stays cycle-free.

Run: pytest src/tests/messaging/test_bulk_delete_valkey_import_hotspot.py -q -n 0
"""

import builtins
import importlib
import sys

import pytest

import src.core.database as database_mod
from src.core.messaging.services.message import edit_delete as edit_delete_mod
from src.core.messaging.services.message.edit_delete import EditDeleteMixin

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

USER_ID = 42
CONV_ID = 501
MODULE = "src.core.messaging.services.message.edit_delete"


class _Row(dict):
    """get_by_id row with dict access used by the service."""


class _Repo:
    def __init__(self, ids):
        self.rows = {
            mid: _Row(
                id=mid,
                conversation_id=CONV_ID,
                author_id=USER_ID,
                deleted=False,
            )
            for mid in ids
        }
        self.soft_deleted = []

    def get_by_id(self, message_id):
        return self.rows.get(message_id)

    def soft_delete(self, message_id, now):
        self.soft_deleted.append(message_id)

    def hard_delete(self, message_id):
        raise AssertionError("hard_delete must not be used here")


class _Participants:
    # Author match is enough to authorize; keep membership true as well.
    def is_participant(self, conversation_id, user_id):
        return True

    def get_participant(self, conversation_id, user_id):
        return None


class _Client:
    def __init__(self):
        self.deleted = []

    def delete(self, key):
        self.deleted.append(key)


def _service(monkeypatch, ids):
    """Build the real bulk-delete service with inert side effects."""
    svc = EditDeleteMixin(db=None)
    svc._repo = _Repo(ids)
    svc._participant_svc = _Participants()
    monkeypatch.setattr(
        edit_delete_mod, "_can_view_conversation_messages", lambda *a, **k: True
    )
    monkeypatch.setattr(
        edit_delete_mod, "search_remove_from_index", lambda *a, **k: None
    )
    monkeypatch.setattr(edit_delete_mod, "cache_delete", lambda *a, **k: None)
    monkeypatch.setattr(
        edit_delete_mod, "_invalidate_unread_after_delete", lambda: None
    )
    monkeypatch.setattr(svc, "_cleanup_thread_links", lambda *a, **k: None)
    return svc


def _ids(n, start=10_000):
    return list(range(start, start + n))


def _count_valkey_imports(monkeypatch, n):
    # Warm up so first-time model/schema construction is not attributed to
    # the per-message path we measure.
    warm_ids = _ids(1)
    _service(monkeypatch, warm_ids).delete_messages_bulk(USER_ID, warm_ids)

    ids = _ids(n)
    svc = _service(monkeypatch, ids)

    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        # Count only the exact statement being hoisted:
        #   from src.core.database import get_valkey_client as get_client
        # Client internals import other names/modules; excluded by name check.
        if name == "src.core.database" and "get_valkey_client" in (fromlist or ()):
            counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        result = svc.delete_messages_bulk(USER_ID, ids)
    finally:
        builtins.__import__ = real_import

    assert result["success_count"] == n, result
    return counter["n"]


def test_bulk_delete_runs_no_valkey_imports_per_message(monkeypatch):
    # Before the fix: one dispatch per deleted message.
    # After: zero, independent of how many messages the batch holds.
    small = _count_valkey_imports(monkeypatch, 5)
    large = _count_valkey_imports(monkeypatch, 50)
    assert small == 0
    assert large == 0


def test_bulk_delete_still_evicts_recent_messages_cache(monkeypatch):
    """Moving the import to module scope must not change eviction behavior."""
    client = _Client()
    monkeypatch.setattr(edit_delete_mod, "get_client", lambda: client)
    ids = _ids(4, start=20_000)
    svc = _service(monkeypatch, ids)

    result = svc.delete_messages_bulk(USER_ID, ids)

    assert result["success_count"] == len(ids)
    assert client.deleted == [f"recent_messages:{CONV_ID}" for _ in ids]


def test_get_client_hoist_has_no_circular_import_on_fresh_load():
    """Re-import the module from scratch to catch any cycle the hoist adds."""
    original = sys.modules.pop(MODULE)
    try:
        reloaded = importlib.import_module(MODULE)
        assert reloaded.get_client is database_mod.get_valkey_client
        assert reloaded.EditDeleteMixin is not original.EditDeleteMixin
    finally:
        sys.modules[MODULE] = original
