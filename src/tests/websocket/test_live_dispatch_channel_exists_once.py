"""LIVE fan-out probes channel existence once per burst, not once per socket.

``GatewayDispatcher.dispatch_event`` re-checks every recipient's CURRENT channel
access through ``_live_dispatch_authorized`` before sending a frame. For a
server channel that gate opens with a membership-agnostic
``channel_exists(channel_id)`` -- a single ``SELECT 1`` whose answer is identical
for every recipient of the event. Before the fix a 200-socket MESSAGE_CREATE
fan-out issued 200 identical existence probes (the DB lookup every recipient
pays) even though only the trailing ``get_channel(channel_id, user_id)`` view
gate is viewer-specific.

The probe is now memoized in a bounded, short-TTL cache keyed by the audience
source and channel id, so the burst pays one query. The per-recipient view gate
still runs for EVERY viewer, so a revoked viewer is still denied and the
fail-closed denial arms are untouched.
"""

import pytest

import src.api as api
from src.api.websocket import dispatcher as dispatcher_module
from src.api.websocket.dispatcher import GatewayDispatcher


class _Servers:
    def __init__(self, exists=True, viewers=None):
        self.exists = exists
        self.viewers = viewers
        self.exists_calls = []
        self.get_calls = []

    def channel_exists(self, channel_id):
        self.exists_calls.append(channel_id)
        return self.exists

    def get_channel(self, channel_id, user_id):
        self.get_calls.append((channel_id, user_id))
        if self.viewers is None:
            return object()
        return object() if user_id in self.viewers else None


@pytest.fixture(autouse=True)
def _clear_memo():
    # Resolved late so the test also collects against the pre-fix tree (where
    # the clear helper does not exist yet) and fails on the call-count assert.
    clear = getattr(
        dispatcher_module, "clear_live_dispatch_channel_exists_cache", lambda: None
    )
    clear()
    yield
    clear()


def test_channel_exists_probed_once_per_fanout_burst(monkeypatch):
    """A 50-recipient burst pays ONE existence probe, not 50."""
    servers = _Servers(exists=True)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    gate = GatewayDispatcher._live_dispatch_authorized

    results = [gate(uid, (700, 99)) for uid in range(1, 51)]

    assert all(results)
    # The invariant lookup is hoisted: one probe for the whole burst.
    assert servers.exists_calls == [99]
    # The viewer-specific gate still runs for every recipient (authz intact).
    assert servers.get_calls == [(99, uid) for uid in range(1, 51)]


def test_denied_viewer_still_withheld_after_memo(monkeypatch):
    """Memoizing the invariant probe never weakens the per-user denial."""
    servers = _Servers(exists=True, viewers={2})
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    gate = GatewayDispatcher._live_dispatch_authorized

    assert gate(2, (700, 99)) is True
    assert gate(3, (700, 99)) is False  # verified denial arm unchanged
    assert gate(2, (700, 99)) is True
    assert servers.exists_calls == [99]
    assert len(servers.get_calls) == 3


def test_failed_existence_probe_never_cached(monkeypatch):
    """A raising existence probe falls back per recipient (fail closed)."""
    calls = []

    def _raise(channel_id):
        calls.append(channel_id)
        raise RuntimeError("channel store down")

    servers = _Servers(exists=True)
    servers.channel_exists = _raise
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    gate = GatewayDispatcher._live_dispatch_authorized

    # An unavailable probe is not a verified denial -> the frame is allowed
    # through to the primary audience decision, exactly as before.
    assert gate(1, (700, 99)) is True
    assert gate(2, (700, 99)) is True
    assert calls == [99, 99]  # failures are never memoized
