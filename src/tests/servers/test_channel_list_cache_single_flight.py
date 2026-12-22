"""Single-flight regression for the API channel-tree read cache.

``GET /servers/{server_id}/channels`` memoizes its permission-filtered channel
tree per viewer in ``server_channels_api`` (TTL 30). The loader is not a single
row read: it checks the server exists, runs the channel query plus a batch
permission evaluation for every channel, and stamps per-channel notification
overrides. A client opening a server fires several components at once (sidebar,
channel view, settings panes) that all request the same tree, and the 30 s TTL
re-expires under normal navigation, so an unguarded cold miss runs the whole
loader once per concurrent request -- a thundering herd on the servers stack.

This pins the coalescing contract: N concurrent cold callers must collapse to
exactly one loader invocation, all of them receive the same listing, and the
next call is served from the warmed cache.
"""

import threading
import time
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.servers import channels as channels_routes
from src.core.database.cache import base, decorators

pytestmark = [pytest.mark.servers, pytest.mark.unit]

_N_CALLERS = 12
_SERVER_ID = "123"
_USER_ID = 7


class _TokenInfo:
    """Minimal stand-in with the real class name used by cache key builders."""

    def __init__(self, user_id: int) -> None:
        self.user_id = user_id
        self.token_type = "user"
        self.account_id = user_id


class _GatedServers:
    """Fake servers module whose channel-tree loader blocks on a gate."""

    def __init__(self) -> None:
        self.get_channels_calls = 0
        self._lock = threading.Lock()
        self.gate = threading.Event()

    def server_exists(self, sid) -> bool:
        return True

    def get_channels(self, uid, sid):
        with self._lock:
            self.get_channels_calls += 1
        self.gate.wait(timeout=5)
        return [
            SimpleNamespace(
                id=11,
                server_id=sid,
                name="general",
                channel_type="text",
                created_at=1,
            )
        ]


class _FakeNotifications:
    def get_channel_overrides_for_user(self, uid):
        return []


@pytest.fixture(autouse=True)
def _isolate():
    """Offline, empty cache/flight state around the test."""

    def _clear():
        base._mem_cache.clear()
        base._mem_cache_sizes.clear()
        base._mem_cache_total_bytes = 0
        decorators.reset_cache_stats_internal()
        decorators.reset_flight_state_internal()

    _clear()
    yield
    _clear()


def test_concurrent_cold_misses_run_one_channel_tree_loader(monkeypatch):
    # No Valkey: the process-local tier is the only cache stage, so the test
    # measures the decorator's coalescing, not a shared-backend lock.
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)

    fake = _GatedServers()
    monkeypatch.setattr(api, "get_servers", lambda: fake)
    monkeypatch.setattr(api, "get_notifications", lambda: _FakeNotifications())

    token = _TokenInfo(_USER_ID)
    barrier = threading.Barrier(_N_CALLERS)
    results = []
    errors = []

    def read_tree():
        try:
            barrier.wait()
            results.append(
                channels_routes.get_server_channels(
                    _SERVER_ID,
                    current_user=token,
                    _channel_list_access_gate=None,
                )
            )
        except Exception as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=read_tree) for _ in range(_N_CALLERS)]
    for t in threads:
        t.start()

    # Hold the loader open until every caller has had time to either enter it
    # (unguarded: the herd) or join the shared in-flight flight (guarded).
    deadline = time.time() + 3
    while time.time() < deadline and fake.get_channels_calls == 0:
        time.sleep(0.01)
    time.sleep(0.2)
    fake.gate.set()
    for t in threads:
        t.join()

    assert errors == []
    assert fake.get_channels_calls == 1, (
        f"{_N_CALLERS} concurrent cold misses ran {fake.get_channels_calls} "
        "identical channel-tree loaders instead of one"
    )
    assert len(results) == _N_CALLERS
    assert all(result == results[0] for result in results)

    # The listing was stored once and serves subsequent readers without a load.
    channels_routes.get_server_channels(
        _SERVER_ID,
        current_user=token,
        _channel_list_access_gate=None,
    )
    assert fake.get_channels_calls == 1
