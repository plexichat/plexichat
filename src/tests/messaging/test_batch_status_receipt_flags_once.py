"""Regression: batch status enrichment must not probe each channel's settings.

``MessageStatusService.get_batch_status_info`` enriches a page of messages with
per-conversation read-receipt visibility. Before this fix it resolved the
``read_receipts_enabled`` flag by calling ``servers.get_channel(conv, user)``
once per *distinct* conversation. That helper re-checks server membership and
``channels.view`` on every call, so a search/page spanning N conversations paid
N redundant authorisation/DB probes just to read one boolean.

The bulk primitive already exists (``get_read_receipts_enabled``, strict-int /
fail-closed / bounded chunks). This test pins that the batch-status path uses
it in a single call and issues no per-conversation ``get_channel`` probes.
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.models import MessageStatusType
from src.core.messaging.services.message_status import MessageStatusService

pytestmark = pytest.mark.messaging

USER = 6101


def _ids(n, conv_base, msg_base):
    convs = [conv_base + i for i in range(n)]
    msgs = [msg_base + i for i in range(n)]
    return convs, msgs


class _StatusRepo:
    """Records the single bulk settings call; stands in for the real repo."""

    def __init__(self):
        self.settings_calls = []

    def get_batch_for_user(self, uid, message_ids):
        return {mid: MessageStatusType.SENT for mid in message_ids}

    def get_batch_counts(self, message_ids):
        return {mid: {"delivery_count": 0, "read_count": 0} for mid in message_ids}

    def get_read_receipts_enabled(self, conversation_ids):
        convs = list(conversation_ids)
        assert len(convs) <= 500, "IN fan-out must stay bounded"
        self.settings_calls.append(convs)
        return {cid: True for cid in convs}


class _MessageRepo:
    def __init__(self, convs, msgs):
        self.by_id = {
            mid: {"id": mid, "conversation_id": cid} for mid, cid in zip(msgs, convs)
        }

    def get_batch_by_ids(self, ids):
        return [self.by_id[i] for i in ids if i in self.by_id]


class _Servers:
    def __init__(self):
        self.get_channel_calls = []

    def get_channel(self, conversation_id, user_id):
        self.get_channel_calls.append(conversation_id)
        return SimpleNamespace(read_receipts_enabled=True)


def _run(convs, msgs):
    status_repo = _StatusRepo()
    message_repo = _MessageRepo(convs, msgs)
    servers = _Servers()
    svc = MessageStatusService(object(), object(), object())
    svc._repo = status_repo
    svc._message_repo = message_repo
    svc._get_servers_module = lambda: servers
    # Bypass the @cached wrapper so the measurement always hits the body.
    result = MessageStatusService.get_batch_status_info.__wrapped__(svc, USER, msgs)
    return servers.get_channel_calls, status_repo.settings_calls, result


def test_batch_status_resolves_receipt_flags_once():
    convs, msgs = _ids(12, 810_000, 820_000)
    calls, settings, result = _run(convs, msgs)

    assert len(result) == 12
    assert calls == [], (
        f"batch status must not call servers.get_channel per conversation (got {calls})"
    )
    assert len(settings) == 1, (
        f"all receipt flags must be resolved in one bounded bulk call (got {settings})"
    )
    assert sorted(settings[0]) == sorted(convs)


def test_batch_status_probe_count_stays_flat_as_conversations_grow():
    small_c, small_m = _ids(4, 830_000, 840_000)
    large_c, large_m = _ids(60, 850_000, 860_000)

    # Before the fix: (4, 0) then (60, 0) -- first number tracks N.
    # After the fix: (0, 1) then (0, 1) -- flat, one bulk call.
    small_calls, small_settings, _ = _run(small_c, small_m)
    large_calls, large_settings, _ = _run(large_c, large_m)

    assert small_calls == [] and len(small_settings) == 1
    assert large_calls == [] and len(large_settings) == 1
    assert sorted(small_settings[0]) == sorted(small_c)
    assert sorted(large_settings[0]) == sorted(large_c)
