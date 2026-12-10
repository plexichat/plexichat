"""The whole-payload guard is scanned once per distinct avatar upload.

An avatar upload runs the same normalisation-heavy guard three times over the
same bytes (route validation, manager re-validation and the declared-type
match). These tests pin that the expensive scan is shared -- and that sharing
never changes a verdict.
"""

from __future__ import annotations

import pytest

from src.core.avatars.manager import upload_guard

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 4096
GIF = b"GIF89a" + b"\x00" * 4096
PNG_WITH_SCRIPT = PNG + b"<script>alert(1)</script>"
POLYGLOT = GIF + b"\x00" * 16 + b"\x89PNG\r\n\x1a\n"


@pytest.fixture(autouse=True)
def _clean_scan_memo():
    upload_guard.clear_scan_memo()
    yield
    upload_guard.clear_scan_memo()


def _count_scans(monkeypatch):
    calls = []
    original = upload_guard._scan_payload

    def counting_scan(data):
        calls.append(len(data))
        return original(data)

    monkeypatch.setattr(upload_guard, "_scan_payload", counting_scan)
    return calls


def test_one_upload_path_scans_the_payload_once(monkeypatch):
    calls = _count_scans(monkeypatch)

    upload_guard.assert_safe_media_payload(PNG)
    assert upload_guard.declared_type_matches_bytes("image/png", PNG) is True
    assert "png" in upload_guard.detect_containers(PNG)
    assert upload_guard.contains_active_content(PNG) is False
    assert upload_guard.serve_payload_is_safe("image/png", PNG) is True

    assert calls == [len(PNG)]


def test_distinct_payloads_are_scanned_independently(monkeypatch):
    calls = _count_scans(monkeypatch)

    upload_guard.assert_safe_media_payload(PNG)
    upload_guard.assert_safe_media_payload(GIF)
    upload_guard.assert_safe_media_payload(PNG)

    assert calls == [len(PNG), len(GIF)]


def test_memo_never_turns_an_unsafe_payload_safe():
    for _ in range(2):  # second pass is served by the memo
        with pytest.raises(upload_guard.UploadContentError):
            upload_guard.assert_safe_media_payload(PNG_WITH_SCRIPT)
    assert upload_guard.serve_payload_is_safe("image/png", PNG_WITH_SCRIPT) is False


def test_polyglot_verdict_is_stable_across_memo_hits():
    first = upload_guard.detect_containers(POLYGLOT)
    second = upload_guard.detect_containers(POLYGLOT)
    assert first == second
    assert upload_guard.is_polyglot(POLYGLOT) is True


def test_memo_is_bounded(monkeypatch):
    calls = _count_scans(monkeypatch)
    for index in range(upload_guard._SCAN_MEMO_MAX + 10):
        payload = PNG + index.to_bytes(4, "big")
        upload_guard.detect_containers(payload)

    assert len(calls) == upload_guard._SCAN_MEMO_MAX + 10
    assert len(upload_guard._scan_memo) <= upload_guard._SCAN_MEMO_MAX
