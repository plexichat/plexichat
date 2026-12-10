"""Multi-worker regression for the transcript-export hourly budget.

``TranscriptExportService`` used to derive its ``requests_per_hour`` count from
the process-local ``_exports`` registry. That registry is hydrated from the
shared records directory at most once per process, so a sibling worker's later
exports were never observed and every worker enforced its own full quota:
under ``--scale backend=N`` the effective limit was N x configured.

The budget is now spent through the shared atomic limiter
(``src.core.database.check_rate_limit``). These tests model N workers by
clearing the local registry between calls while the shared counter persists.
"""

from typing import Any, cast

import pytest

import utils.config as config_mod
from src.core.messaging.services.export import TranscriptExportService
from src.core.database.cache import rate_limit as shared_limiter


class _StubMessages:
    def __init__(self, msgs):
        self._msgs = msgs

    def get_by_conversation(
        self,
        conversation_id,
        limit=10000,
        from_ts=None,
        to_ts=None,
        ascending=False,
    ):
        return list(self._msgs[:limit])


class _StubParticipants:
    def __init__(self, allowed=True):
        self._allowed = allowed

    def exists(self, conversation_id, user_id):
        return self._allowed


def _sample_messages(n=2):
    return [
        {
            "id": str(1000 + i),
            "author_id": "42",
            "content": f"hello {i}",
            "created_at": 1700000000000 + i,
            "edited_at": None,
            "reply_to_id": None,
        }
        for i in range(n)
    ]


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    state = {"limit": 2}
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": str(tmp_path),
                "rate_limit": {"requests_per_hour": state["limit"]},
                "temporary_storage_hours": 24,
                "max_messages_per_export": 10000,
            }
        try:
            return real_get(key, default)
        except Exception:
            return default

    monkeypatch.setattr(config_mod, "get", fake_get)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    yield state
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = False


def _install_shared_store(monkeypatch):
    """Back the shared limiter with one atomic in-memory INCR store."""
    store = {}

    class FakeClient:
        def eval_lua(self, script, keys, args):
            key = keys[0]
            store[key] = store.get(key, 0) + 1
            return store[key]

    monkeypatch.setattr(shared_limiter, "get_client", lambda: FakeClient())
    monkeypatch.setattr(shared_limiter, "is_available", lambda: True)
    return store


def _make_svc():
    return TranscriptExportService(
        None,
        cast(Any, _StubMessages(_sample_messages())),
        cast(Any, _StubParticipants(True)),
    )


def _new_worker_view():
    """Drop the local registry: what a sibling worker process starts with."""
    TranscriptExportService._exports.clear()


def test_budget_is_shared_not_rebuilt_from_the_local_registry(export_env, monkeypatch):
    """A worker with an empty registry must still see the fleet's spend.

    Pre-fix, ``_exports`` was the counter, so clearing it (a sibling worker,
    or a restart) handed out a brand-new full budget.
    """
    store = _install_shared_store(monkeypatch)
    svc = _make_svc()

    for _ in range(2):
        result = svc.request_export(cast(Any, "42"), cast(Any, "7"), "json")
        assert result["status"] == "ready"

    _new_worker_view()
    denied = svc.request_export(cast(Any, "42"), cast(Any, "7"), "json")
    assert denied["status"] == "failed"
    assert "Rate limit" in (denied["error"] or "")
    # The budget lives in the shared store, not the local registry that was
    # just discarded.
    assert store


def test_other_users_keep_their_own_budget(export_env, monkeypatch):
    """The shared counter is scoped per user, not one fleet-wide bucket."""
    _install_shared_store(monkeypatch)
    svc = _make_svc()

    for _ in range(2):
        assert (
            svc.request_export(cast(Any, "42"), cast(Any, "7"), "json")["status"]
            == "ready"
        )
    _new_worker_view()
    # User 84 never spent the budget user 42 exhausted.
    assert (
        svc.request_export(cast(Any, "84"), cast(Any, "7"), "json")["status"] == "ready"
    )
