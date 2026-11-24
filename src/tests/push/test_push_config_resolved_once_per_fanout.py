"""Push config is request-invariant: resolve it once per device fan-out.

``_send_to_platform`` is invoked once per device token (and, via bulk push,
for every user's every device). The ``push_notifications`` config block it
reads is process-wide and does not change between tokens of one request, yet
the old code re-ran the import + ``config.get`` for each token: a 10-device
fan-out paid 10 identical config resolutions. This pins the hoist to a single
resolution per ``send_push``/``send_push_async`` call.
"""

import pytest

import utils.config as config
from src.core.push.manager.delivery import DeliveryMixin

pytestmark = pytest.mark.unit


class _FakeDB:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))


class _ConfigCountingManager(DeliveryMixin):
    """Real ``_send_to_platform``; only the network transports are stubbed."""

    def __init__(self, tokens_by_user):
        self._db = _FakeDB()
        self._notifications = None
        self._tokens = tokens_by_user
        self.platform_calls = []

    def get_user_tokens(self, user_id, platform=None):
        return list(self._tokens.get(user_id, []))

    def _get_timestamp(self):
        return 1000

    @staticmethod
    def _token_blind_index(token):  # pyright: ignore[reportIncompatibleMethodOverride]
        return f"idx:{token}"

    def _send_web_push(
        self, token_record, title, body, data, push_config, priority="high"
    ):
        self.platform_calls.append(push_config)
        return True

    def _send_fcm(self, token, title, body, data, push_config, priority="high"):
        self.platform_calls.append(push_config)
        return True

    def _send_apns(
        self, token, title, body, data, badge, sound, push_config, priority="high"
    ):
        self.platform_calls.append(push_config)
        return True


def _count_push_config_reads(monkeypatch):
    real_get = config.get
    calls = []

    def counting_get(key, default=None):
        if key == "push_notifications":
            calls.append(key)
        return real_get(key, default)

    monkeypatch.setattr(config, "get", counting_get)
    return calls


def _tokens(count):
    return [{"token": f"tok{i}", "platform": "android"} for i in range(count)]


def test_sync_fanout_resolves_push_config_once_for_all_devices(monkeypatch):
    calls = _count_push_config_reads(monkeypatch)
    mgr = _ConfigCountingManager({7: _tokens(5)})

    assert mgr.send_push(7, "title", "body") == 5
    assert len(mgr.platform_calls) == 5
    assert len(calls) == 1, (
        "push_notifications config must be resolved once per send, "
        f"not once per device (resolved {len(calls)} times)"
    )


@pytest.mark.asyncio
async def test_async_fanout_resolves_push_config_once_for_all_devices(monkeypatch):
    calls = _count_push_config_reads(monkeypatch)
    mgr = _ConfigCountingManager({7: _tokens(5)})

    assert await mgr.send_push_async(7, "title", "body") == 5
    assert len(mgr.platform_calls) == 5
    assert len(calls) == 1, (
        "push_notifications config must be resolved once per send, "
        f"not once per device (resolved {len(calls)} times)"
    )


def test_config_error_fails_closed_to_empty_block(monkeypatch):
    real_get = config.get

    def failing_get(key, default=None):
        if key == "push_notifications":
            raise RuntimeError("config store unavailable")
        return real_get(key, default)

    monkeypatch.setattr(config, "get", failing_get)
    mgr = _ConfigCountingManager({7: _tokens(2)})

    # An unreadable config must not crash the fan-out and must hand the
    # transports an empty block (no credentials), exactly as before.
    assert mgr.send_push(7, "title", "body") == 2
    assert mgr.platform_calls == [{}, {}]


def test_scope_is_reset_between_requests(monkeypatch):
    calls = _count_push_config_reads(monkeypatch)
    mgr = _ConfigCountingManager({7: _tokens(2)})

    mgr.send_push(7, "title", "body")
    mgr.send_push(7, "title", "body")

    # Each request re-resolves once: no value leaks into the next request.
    assert len(calls) == 2
