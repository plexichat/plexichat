"""PERF/SEC regression: the process-local transcript-export registry must
reclaim expired entries on the *write* path, not only on status/download reads.

``TranscriptExportService._exports`` is a process-global dict keyed by export
id. Every ``request_export`` inserts a record whose ``expires_at`` is the
retention deadline, but eviction lived only in ``get_export_status`` and
``get_export_file_path``. A workload that creates exports and never polls them
(a bulk exporter, or an attacker churning accounts) therefore grew the dict
forever: the TTL was recorded but never enforced, so old records pinned their
metadata (and disk-file references) for the lifetime of the worker.

This test proves the leak by issuing a burst of exports with a zero-length
retention window and never asking for their status. Before the fix the registry
grows once per request; after the fix the write path reclaims expired entries
so the dict stays bounded.
"""

from typing import Any, cast

import pytest

import utils.config as config_mod
from src.core.messaging.services.export import TranscriptExportService


class _StubMessages:
    def get_by_conversation(
        self, conversation_id, limit=10000, from_ts=None, to_ts=None, ascending=False
    ):
        return []


class _StubParticipants:
    def exists(self, conversation_id, user_id):
        return True


def _service() -> TranscriptExportService:
    return TranscriptExportService(
        None, cast(Any, _StubMessages()), cast(Any, _StubParticipants())
    )


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": str(tmp_path),
                "rate_limit": {"requests_per_hour": 100_000},
                # Records are expired the instant they are written, so the only
                # thing that can keep the registry bounded is write-path
                # reclamation of expired entries.
                "temporary_storage_hours": 0,
                "max_messages_per_export": 10,
            }
        try:
            return real_get(key, default)
        except Exception:
            return default

    monkeypatch.setattr(config_mod, "get", fake_get)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    yield tmp_path
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = False


def test_write_only_load_does_not_grow_registry_unbounded(export_env):
    svc = _service()
    for _ in range(40):
        result = svc.request_export(cast(Any, 42), cast(Any, 7))
        assert result["status"] == "ready"

    # Every record is already expired, so at most the most recent one may still
    # be resident. Before the fix all 40 accumulated here.
    assert len(TranscriptExportService._exports) <= 2, (
        "expired export records accumulated on the write path: "
        f"{len(TranscriptExportService._exports)} entries"
    )
