"""PERF: push recipient reads run once, together, with fields/authz unchanged.

``send_push_async`` used to await two independent reads serially: the
already-authorized recipient's device tokens and that recipient's per-server
``mobile_push`` preference. Both are keyed only by the recipient id (plus the
already-bounded server scope carried in ``data``), fill disjoint fields, and
neither consults the other's result, so ``asyncio.gather`` resolves them
together. A thread barrier proves the overlap deterministically (no elapsed
time is measured); call counts prove each read runs once; assertions pin the
payload fields, the per-field fail-closed fallback and the lookup keys.
"""

import threading
from types import SimpleNamespace

import pytest

from src.core.push.manager.delivery import DeliveryMixin

USER_ID = 5150
SERVER_ID = 8800
DATA = {"server_id": str(SERVER_ID), "channel_id": "999"}


class _DB:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params):
        self.calls.append((sql, params))


class _Manager(DeliveryMixin):
    def __init__(self, notifications=None):
        self._db = _DB()
        self._notifications = notifications
        self.sent_payloads = []

    def get_user_tokens(self, user_id, platform=None):
        return [{"token": name, "platform": "android"} for name in ("a", "b")]

    def _send_to_platform(
        self, token_record, title, body, data, badge, sound, priority
    ):
        self.sent_payloads.append(
            {
                "token": token_record["token"],
                "title": title,
                "body": body,
                "data": dict(data) if data is not None else None,
                "badge": badge,
                "sound": sound,
                "priority": priority,
            }
        )
        return True

    def _get_timestamp(self):
        return 1234

    @staticmethod
    def _token_blind_index(token):  # pyright: ignore[reportIncompatibleMethodOverride]
        return f"idx:{token}"


async def _run(monkeypatch, *, fail_settings=False):
    barrier = threading.Barrier(2, timeout=10)
    calls = {"tokens": 0, "settings": 0}

    def _tokens(uid, platform=None):
        calls["tokens"] += 1
        barrier.wait()
        assert int(uid) == USER_ID  # keyed by the already-authorized recipient
        return [{"token": name, "platform": "android"} for name in ("a", "b")]

    class _Notifications:
        def get_notification_settings(self, uid, server_id):
            calls["settings"] += 1
            barrier.wait()
            assert int(uid) == USER_ID
            assert int(server_id) == SERVER_ID  # per-server scope unchanged
            if fail_settings:
                raise RuntimeError("preference store unavailable")
            return SimpleNamespace(mobile_push=True)

    manager = _Manager(_Notifications())
    monkeypatch.setattr(manager, "_lookup_user_tokens", _tokens)

    sent = await manager.send_push_async(
        USER_ID,
        "title",
        "body",
        data=DATA,
        badge=3,
        sound="ping",
        priority="normal",
    )
    return sent, manager, calls


@pytest.mark.asyncio
async def test_push_reads_run_once_in_parallel_with_unchanged_fields(monkeypatch):
    sent, manager, calls = await _run(monkeypatch)

    # Both reads reached the barrier: neither waited for the other to finish.
    assert calls == {"tokens": 1, "settings": 1}
    assert sent == 2
    assert sorted(p["token"] for p in manager.sent_payloads) == ["a", "b"]
    assert [p["title"] for p in manager.sent_payloads] == ["title", "title"]
    assert [p["body"] for p in manager.sent_payloads] == ["body", "body"]
    assert [p["data"] for p in manager.sent_payloads] == [DATA, DATA]
    assert [p["badge"] for p in manager.sent_payloads] == [3, 3]
    assert [p["sound"] for p in manager.sent_payloads] == ["ping", "ping"]
    assert [p["priority"] for p in manager.sent_payloads] == ["normal", "normal"]


@pytest.mark.asyncio
async def test_settings_failure_fails_closed_with_both_reads_once(monkeypatch):
    sent, manager, calls = await _run(monkeypatch, fail_settings=True)

    assert calls == {"tokens": 1, "settings": 1}
    assert sent == 0
    assert manager.sent_payloads == []
