"""Bulk message delete reads candidate rows in ONE batched query.

``EditDeleteMixin.delete_messages_bulk`` used to call ``self._repo.get_by_id``
once per candidate message (up to 100 per request): a 100-id bulk delete paid
100 single-row SELECTs before any authorization or delete ran. The row read is
now one ``get_batch_by_ids`` call; rows are keyed by id while the loop still
walks the caller's id list in order, preserving per-message authorization,
failure bookkeeping, per-message cleanup and the caller's single bulk event.
Managers without a bulk accessor keep the original per-id path.

Scalar/attribute assertions only: no network, no DOM, no deep diffs.
"""

import pytest

from src.core.messaging.services.message import edit_delete as edit_delete_mod
from src.core.messaging.services.message.edit_delete import EditDeleteMixin

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

VIEWER = 42
CONV = 9001
IDS = [1001, 1002, 1003, 9999]  # last id is absent from the store
DELETED = [1001, 1002, 1003]


class _Row(dict):
    """Dict-access row with the columns the bulk-delete loop reads."""


class _SpyRepo:
    def __init__(self):
        self.rows = {
            mid: _Row(id=mid, conversation_id=CONV, author_id=VIEWER, deleted=False)
            for mid in DELETED
        }
        self.batch_calls = 0
        self.batch_arg = None
        self.get_by_id_calls = 0
        self.soft_deleted = []

    def get_batch_by_ids(self, ids):
        self.batch_calls += 1
        self.batch_arg = list(ids)
        return [self.rows[mid] for mid in ids if mid in self.rows]

    def get_by_id(self, mid):
        self.get_by_id_calls += 1
        return self.rows.get(mid)

    def soft_delete(self, mid, now):
        self.soft_deleted.append(mid)

    def hard_delete(self, mid):
        raise AssertionError("hard_delete must not be used here")


class _Participants:
    def is_participant(self, conversation_id, user_id):
        return True

    def get_participant(self, conversation_id, user_id):
        raise AssertionError("author path must not need a participant lookup")


class _Servers:
    # No backing channel: view gate is a no-op and moderator probe returns False.
    _setup_complete = False


def _service(monkeypatch, repo):
    svc = EditDeleteMixin(db=None)
    svc._repo = repo
    svc._participant_svc = _Participants()
    monkeypatch.setattr(edit_delete_mod, "_get_servers_module", lambda: _Servers())
    monkeypatch.setattr(
        edit_delete_mod, "_invalidate_unread_after_delete", lambda: None
    )
    monkeypatch.setattr(
        edit_delete_mod, "search_remove_from_index", lambda *a, **k: None
    )
    monkeypatch.setattr(edit_delete_mod, "cache_delete", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.database.get_valkey_client", lambda: None, raising=False
    )
    monkeypatch.setattr(svc, "_cleanup_thread_links", lambda *a, **k: None)
    return svc


def test_bulk_delete_reads_rows_in_one_batch(monkeypatch):
    repo = _SpyRepo()
    result = _service(monkeypatch, repo).delete_messages_bulk(VIEWER, IDS)

    assert repo.batch_calls == 1
    assert repo.batch_arg == IDS
    assert repo.get_by_id_calls == 0
    assert result["success_count"] == 3
    assert result["deleted_ids"] == DELETED
    assert result["failed_ids"] == [9999]
    assert result["failed_count"] == 1
    assert repo.soft_deleted == DELETED


def test_bulk_delete_falls_back_to_per_id_without_bulk_accessor(monkeypatch):
    repo = _SpyRepo()
    repo.get_batch_by_ids = None  # legacy manager / accessor missing

    result = _service(monkeypatch, repo).delete_messages_bulk(VIEWER, IDS)

    assert repo.batch_calls == 0
    assert repo.get_by_id_calls == len(IDS)
    assert result["deleted_ids"] == DELETED
    assert result["failed_ids"] == [9999]
    assert repo.soft_deleted == DELETED
