"""The in-memory upload path must scan a browser-renderable body once.

``upload_stream`` runs its own active-markup pre-scan before handing an
in-memory payload to ``_run_security_validation`` -- and that validator runs
``contains_active_markup`` again on exactly the same bytes. The pre-scan is
only needed for the spooled (temp-file) path, where the ``FileValidator``
never sees the payload. For an 8 MiB browser-renderable upload the duplicate
scan was ~220 ms of pure warm-path work (the scan is dominated by the
event-handler regex), twice per upload.

These tests count real calls to the scanner (no timing), pin that the spooled
path keeps its guard, and pin that a polyglot is still rejected.
"""

import io

import pytest

import src.core.media._upload as upload_module
import src.core.media.security.validation as validation_module
from src.core.media.exceptions import FileTypeError

AUDIO_MAGIC = b"\xff\xfb"
CLEAN_AUDIO = AUDIO_MAGIC + b"\x00" * 4096
POLYGLOT_AUDIO = AUDIO_MAGIC + b"\x00" * 32 + b"<svg onload=alert(1)>"


def _upload(manager, payload: bytes, size=None):
    return manager.upload_stream(
        user_id=1,
        stream=io.BytesIO(payload),
        filename="clip.mp3",
        content_type="audio/mpeg",
        size=len(payload) if size is None else size,
    )


def _count_scans(monkeypatch) -> list:
    """Record every active-markup scan, from both call sites."""
    calls = []
    real = validation_module.contains_active_markup

    def counting(data):
        calls.append(len(data))
        return real(data)

    # ``_upload`` imported the name at module load, so patch both bindings.
    monkeypatch.setattr(upload_module, "contains_active_markup", counting)
    monkeypatch.setattr(validation_module, "contains_active_markup", counting)
    return calls


def test_in_memory_upload_scans_body_once(media_manager, monkeypatch):
    calls = _count_scans(monkeypatch)

    result = _upload(media_manager, CLEAN_AUDIO)

    assert result.size == len(CLEAN_AUDIO)
    # FileValidator already scans in-memory payloads; the pre-scan must not
    # repeat it. Before the fix this recorded the body twice.
    assert calls == [len(CLEAN_AUDIO)]


def test_spooled_upload_keeps_its_pre_scan(media_manager, monkeypatch):
    calls = _count_scans(monkeypatch)

    # size=0 forces the temp-file path even for a small payload; the
    # FileValidator is not run for non-XML spooled uploads, so the pre-scan
    # is the only guard and must survive.
    result = _upload(media_manager, CLEAN_AUDIO, size=0)

    assert result.size == len(CLEAN_AUDIO)
    assert calls == [len(CLEAN_AUDIO)]


def test_in_memory_polyglot_still_rejected(media_manager):
    with pytest.raises(FileTypeError):
        _upload(media_manager, POLYGLOT_AUDIO)
