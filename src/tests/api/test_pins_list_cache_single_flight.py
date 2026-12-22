"""Single-flight regression for the pins listing API cache.

``GET /channels/{channel_id}/pins`` is served by a 120s ``@cached`` body keyed
per credential and channel. A cold miss runs the whole page: channel
resolution, the participant + channel-view gates, the pinned-message join
query and the author/reaction/poll/embed enrichment fan-out. When the entry
expires under load, N clients of the same channel arrive together and -- with
no coalescing -- each runs that identical work, a thundering herd on the
database and the threadpool.

This pins the coalescing contract: N concurrent cold callers for one key must
collapse to exactly one loader invocation, every caller receives the same
listing, and the next call is served warm without another load.
"""

import asyncio
import threading

import pytest

import src.api as api_module
from src.api.routes.messages import messages_list
from src.core.auth.models import AccountType, TokenInfo
from src.core.database.cache import base, decorators

pytestmark = [pytest.mark.api]

_N_CALLERS = 12
_CHANNEL_ID = 987654321
_CONVERSATION_ID = 555000111


def _token(uid: int = 7) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user{uid}",
        account_type=AccountType.USER,
    )


class _Channel:
    conversation_id = _CONVERSATION_ID


class _Servers:
    """Minimal servers module: one visible channel backing a conversation."""

    def __init__(self):
        self.get_channel_calls = 0

    def get_channel(self, channel_id, actor_id):
        self.get_channel_calls += 1
        return _Channel()


class _Messaging:
    """Fake pin service whose one read blocks until the test opens the gate."""

    def __init__(self):
        self.calls = 0
        self._lock = threading.Lock()
        self.gate = threading.Event()

    def get_pinned_messages(self, user_id, conversation_id, limit=100):
        with self._lock:
            self.calls += 1
        self.gate.wait(timeout=5)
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


@pytest.mark.asyncio
async def test_concurrent_cold_misses_run_one_loader(monkeypatch):
    # No Valkey: the process-local tier is the only cache stage, so the test
    # measures the decorator's coalescing, not a shared-backend lock.
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)

    servers = _Servers()
    messaging = _Messaging()
    monkeypatch.setattr(api_module, "get_servers", lambda: servers)
    monkeypatch.setattr(api_module, "get_messaging", lambda: messaging)
    monkeypatch.setattr(api_module, "get_auth", lambda: None)
    monkeypatch.setattr(api_module, "get_db", lambda: None)
    monkeypatch.setattr(api_module, "get_media", lambda: None)
    monkeypatch.setattr(api_module, "get_polls", lambda: None)
    monkeypatch.setattr(api_module, "get_embeds", lambda: None)
    # Enrichment helpers run over an empty page; stub them so the test only
    # measures how many times the cached loader executes.
    monkeypatch.setattr(
        messages_list, "batch_attachment_file_ids", lambda *a, **k: None
    )
    monkeypatch.setattr(messages_list, "batch_poll_results", lambda *a, **k: {})
    monkeypatch.setattr(
        messages_list, "batch_embed_suppressed_ids", lambda *a, **k: set()
    )

    token = _token()
    calls = [
        asyncio.create_task(
            messages_list.get_pinned_messages(
                str(_CHANNEL_ID), limit=50, current_user=token
            )
        )
        for _ in range(_N_CALLERS)
    ]

    # Hold the loader open until every caller has had time to either enter it
    # (unguarded: the herd) or join the shared in-flight flight (guarded).
    deadline = asyncio.get_running_loop().time() + 3
    while asyncio.get_running_loop().time() < deadline and messaging.calls == 0:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    messaging.gate.set()

    results = await asyncio.gather(*calls)

    assert messaging.calls == 1, (
        f"{_N_CALLERS} concurrent cold misses ran {messaging.calls} "
        "identical pinned-message loaders instead of one"
    )
    assert results == [[]] * _N_CALLERS

    # The page was stored once and serves subsequent readers without a load.
    assert (
        await messages_list.get_pinned_messages(
            str(_CHANNEL_ID), limit=50, current_user=token
        )
        == []
    )
    assert messaging.calls == 1
