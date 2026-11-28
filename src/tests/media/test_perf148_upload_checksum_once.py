"""PERF-148: hash an upload payload once when the bytes are unchanged.

The in-memory ``upload_file`` path computed SHA-256 of ``file_data`` for the
dedupe/identity check (``checksum_raw``) and then computed SHA-256 again over
the very same bytes for storage and the ``media_files`` row whenever no
compression replaced the payload. That second hash is redundant.

Run with:
    .venv/bin/pytest -n 0 -q src/tests/media/test_perf148_upload_checksum_once.py
"""

from __future__ import annotations

import hashlib
import threading

PAYLOAD = b"PERF-148 identical payload " * 8
EXPECTED = hashlib.sha256(PAYLOAD).hexdigest()


def test_upload_file_hashes_unmodified_payload_once(media_module, monkeypatch):
    manager = media_module._manager

    # No compression in this request: final_data is exactly file_data and the
    # digest computed for the dedupe check is the digest storage needs too.
    monkeypatch.setattr(manager, "_compression_manager", None)

    owner_thread = threading.get_ident()
    hashed = []
    real_compute = manager._compute_checksum

    def counting_compute(data: bytes) -> str:
        if threading.get_ident() == owner_thread:
            hashed.append(bytes(data))
        return real_compute(data)

    monkeypatch.setattr(manager, "_compute_checksum", counting_compute)

    result = manager.upload_file(
        user_id=1,
        file_data=PAYLOAD,
        filename="perf148.txt",
        content_type="text/plain",
    )

    # Value invariant: the stored checksum is the SHA-256 of the exact bytes.
    assert result.checksum == EXPECTED
    # Call-count invariant: those bytes were hashed exactly once in the request.
    assert hashed == [PAYLOAD], f"expected one hash of the payload, got {len(hashed)}"
