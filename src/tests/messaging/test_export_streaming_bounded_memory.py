"""Regression: transcript export is streamed, never fully materialised.

``request_export`` used to render the whole transcript before writing it: the
JSON list plus its ``json.dumps`` string, the CSV ``StringIO``, or the txt/html
line list were all resident together with the message rows, so peak memory grew
with the export size (measured 40+ MiB for a 19 MiB CSV transcript). Generation
is now chunked and written straight to the private artifact file.

These tests pin (a) byte-identical output, (b) a flat traced peak while the
artifact grows, and (c) that the request path actually uses the streaming
writer rather than joining first.
"""

import datetime as dt
import gc
import os
import tracemalloc
from typing import Any, cast

import pytest

import utils.config as config_mod
from src.core.database.cache import rate_limit as shared_limiter
from src.core.messaging.services import export as export_mod
from src.core.messaging.services.export import TranscriptExportService

pytestmark = pytest.mark.messaging

_FORMATS = ("json", "csv", "txt", "html")
_MESSAGE_COUNT = 2000
_CONTENT_SIZE = 4096
# The synthetic artifact is >5 MiB; a fully materialised export peaks above it.
_PEAK_CEILING = 4 * 1024 * 1024


def _messages(count=_MESSAGE_COUNT, size=_CONTENT_SIZE):
    return [
        {
            "id": 10_000 + i,
            "author_id": 7,
            "content": "x" * size,
            "created_at": 1_700_000_000_000 + i,
            "edited_at": None,
            "reply_to_id": None,
        }
        for i in range(count)
    ]


def _peak_of(fn):
    """Run ``fn`` and return (result, peak traced bytes during the run)."""
    gc.collect()
    tracemalloc.start()
    try:
        result = fn()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak


@pytest.mark.parametrize("export_format", _FORMATS)
def test_streamed_generation_peak_is_bounded(tmp_path, export_format):
    messages = _messages()
    chunks = getattr(
        TranscriptExportService(None, None, None), f"_iter_{export_format}_chunks"
    )
    path = str(tmp_path / f"transcript.{export_format}")

    _, peak = _peak_of(
        lambda: TranscriptExportService._write_private_stream(path, chunks(messages))
    )

    size = os.path.getsize(path)
    assert size > 5 * 1024 * 1024
    assert peak < _PEAK_CEILING, (
        f"{export_format} export peaked at {peak / 1024 / 1024:.1f} MiB for a "
        f"{size / 1024 / 1024:.1f} MiB artifact; generation must stay chunked"
    )


class _FixedDatetime(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2024, 1, 1, tzinfo=tz)


@pytest.mark.parametrize("export_format", _FORMATS)
def test_chunked_output_matches_the_whole_document_helpers(
    monkeypatch, export_format
):
    monkeypatch.setattr(export_mod, "datetime", _FixedDatetime)
    messages = _messages(count=3, size=32) + [
        {"id": 1, "content": 'ünïcode 🚀\n"quoted"'}
    ]
    svc = TranscriptExportService(None, None, None)

    whole, _mime = getattr(svc, f"_generate_{export_format}")(messages, 7)
    chunked = "".join(getattr(svc, f"_iter_{export_format}_chunks")(messages))

    assert chunked == whole


class _StubParticipants:
    def exists(self, conversation_id, user_id):
        return True


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    real_get = config_mod.get

    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": str(tmp_path),
                "rate_limit": {"requests_per_hour": 100_000},
                "temporary_storage_hours": 24,
                "max_messages_per_export": 10_000,
            }
        try:
            return real_get(key, default)
        except Exception:
            return default

    store = {}

    class FakeClient:
        def eval_lua(self, script, keys, args):
            key = keys[0]
            store[key] = store.get(key, 0) + 1
            return store[key]

    monkeypatch.setattr(config_mod, "get", fake_get)
    monkeypatch.setattr(shared_limiter, "get_client", lambda: FakeClient())
    monkeypatch.setattr(shared_limiter, "is_available", lambda: True)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    yield
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = False


@pytest.mark.parametrize("export_format", _FORMATS)
def test_request_export_writes_the_artifact_in_bounded_chunks(
    export_env, monkeypatch, export_format
):
    messages = _messages()
    svc = TranscriptExportService(None, cast(Any, None), cast(Any, _StubParticipants()))
    monkeypatch.setattr(svc, "_get_messages_for_export", lambda *a, **k: messages)

    result, peak = _peak_of(
        lambda: svc.request_export(cast(Any, 42), cast(Any, 7), export_format)
    )

    assert result["status"] == "ready", result
    size = os.path.getsize(result["file_path"])
    assert size > 5 * 1024 * 1024
    assert peak < _PEAK_CEILING, (
        f"request_export peaked at {peak / 1024 / 1024:.1f} MiB for a "
        f"{size / 1024 / 1024:.1f} MiB artifact; it must stream to disk"
    )
