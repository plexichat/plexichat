"""Regression: a cached last-chat dict must be copy-on-read isolated.

``LastChatService.get_last_chat`` normalizes legacy string IDs by assigning
into the dict handed back by ``cache_get``. On the process-local L1 tier that
is the very object held in the cache, so the assignment silently rewrites the
shared memo for every later request in the worker and drifts from the
authoritative Valkey value. This pins the read-boundary contract: a caller may
normalize its own result without touching the cached value.

All collaborators are in-process stubs: no Valkey, no sleeps, no DB.
"""

from __future__ import annotations

import pytest

from src.core.messaging.services import last_chat as mod
from src.core.messaging.services.last_chat import LastChatService

pytestmark = pytest.mark.messaging

USER = 1
KEY = "last_chat:1"

# A legacy-shaped cached value: the IDs are strings, as stored by Valkey.
_LEGACY = {
    "conversation_id": "42",
    "last_message_id": "9",
    "scroll_position": "3",
    "updated_at": 1700000000000,
}


class _Participants:
    def __init__(self, allow=True):
        self.allow = allow
        self.checked = []

    def is_participant(self, conversation_id, user_id):
        self.checked.append((conversation_id, user_id))
        return self.allow


class _NoDB:
    """A cache hit must never consult the authoritative store."""

    def fetch_one(self, *args, **kwargs):
        raise AssertionError("cache hit must not read the DB")

    def fetch_all(self, *args, **kwargs):
        raise AssertionError("cache hit must not read the DB")

    def execute(self, *args, **kwargs):
        raise AssertionError("cache hit must not write the DB")


@pytest.fixture
def memo():
    return dict(_LEGACY)


@pytest.fixture
def deleted():
    return []


@pytest.fixture
def service(monkeypatch, memo, deleted):
    # Simulate the L1 hit: cache_get returns the cached object itself.
    monkeypatch.setattr(mod, "cache_get", lambda key: memo)
    monkeypatch.setattr(mod, "cache_set", lambda *a, **k: None)
    monkeypatch.setattr(mod, "cache_delete", lambda key: deleted.append(key))
    # The read gate is exercised in its own tests; keep this one on the copy
    # contract and avoid importing the API/servers module.
    monkeypatch.setattr(
        LastChatService,
        "_conversation_read_allowed",
        lambda self, user_id, conversation_id: True,
    )
    return LastChatService(_NoDB(), participant_svc=_Participants())


def test_coercion_does_not_mutate_the_cached_dict(service, memo):
    original = dict(memo)

    first = service.get_last_chat(USER)

    assert first is not memo
    assert first["conversation_id"] == 42
    assert first["last_message_id"] == 9
    assert first["scroll_position"] == 3
    assert first["updated_at"] == original["updated_at"]
    assert memo == original  # the L1 object was never rewritten

    # A second request sees the same authoritative legacy values and
    # normalizes its own copy -- no cross-request corruption.
    second = service.get_last_chat(USER)
    assert second is not first
    assert second["conversation_id"] == 42
    assert memo == original


def test_caller_mutation_of_result_does_not_poison_the_l1(service, memo):
    original = dict(memo)

    result = service.get_last_chat(USER)
    result["conversation_id"] = 999
    result["last_message_id"] = 999
    result["injected"] = True

    assert memo == original
    again = service.get_last_chat(USER)
    assert again["conversation_id"] == 42
    assert again["last_message_id"] == 9
    assert "injected" not in again


def test_denied_cached_state_deletes_key_without_rewriting_memo(
    service, memo, deleted
):
    original = dict(memo)
    service._participant_svc = _Participants(allow=False)

    assert service.get_last_chat(USER) is None
    assert deleted == [KEY]
    assert memo == original
