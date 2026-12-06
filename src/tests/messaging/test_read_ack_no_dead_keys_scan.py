"""PERF: read acknowledgements must not issue keyspace scans that cannot match.

``invalidate_pattern`` issues a full Valkey ``KEYS`` scan. The read-state
paths used to call it with ``msg:obj:*:<conversation_id>:*`` on every ack,
including once per channel in a bulk ack, but message objects are stored as
``msg:obj:{message_id}`` with no conversation segment. Those scans could
never match a key. These tests pin that the dead pattern is gone while the
real per-conversation and shared invalidations still run.
"""

import pytest

import src.core.database as database


def _record_invalidations(monkeypatch):
    seen = []

    def record(pattern, **kwargs):
        seen.append(str(pattern))
        return 0

    monkeypatch.setattr(database, "invalidate_pattern", record)
    return seen


@pytest.mark.messaging
class TestReadAckNoDeadKeysScan:
    def test_single_ack_has_no_impossible_message_object_scan(
        self, messaging_manager, two_users, monkeypatch
    ):
        author, reader = two_users
        dm = messaging_manager.create_dm(author.id, reader.id)
        messaging_manager.send_message(author.id, dm.id, "unread")

        seen = _record_invalidations(monkeypatch)
        messaging_manager._message_status_svc.mark_read(reader.id, dm.id)

        assert not [p for p in seen if p.startswith("msg:obj:*:")]
        assert f"msg:recent:{dm.id}" in seen
        assert "msg_reader_ids:*" in seen

    def test_bulk_ack_has_no_impossible_message_object_scan(
        self, messaging_manager, two_users, monkeypatch
    ):
        author, reader = two_users
        dms = [
            messaging_manager.create_dm(author.id, reader.id),
            messaging_manager.create_dm(author.id, reader.id),
        ]
        for dm in dms:
            messaging_manager.send_message(author.id, dm.id, "unread")

        seen = _record_invalidations(monkeypatch)
        messaging_manager._message_status_svc.mark_read_bulk(
            reader.id, [(dm.id, None) for dm in dms]
        )

        assert not [p for p in seen if p.startswith("msg:obj:*:")]
        assert "msg_reader_ids:*" in seen
        for dm in dms:
            assert f"msg:recent:{dm.id}" in seen
