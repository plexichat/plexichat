"""Scalar regressions for the hoisted hashlib import in DSAR export checksums."""

from __future__ import annotations

import hashlib

from src.core.dsar import export_formats
from src.core.dsar.export_formats import ExportFormatGenerator


def test_hashlib_bound_at_module_scope():
    """hashlib is bound once at import time, not re-imported per export."""
    assert export_formats.hashlib is hashlib


def test_checksum_matches_sha256():
    """Hoisting the import must not change a single checksum byte."""
    payload = b"dsar export payload \x00\xff"
    expected = hashlib.sha256(payload).hexdigest()
    assert ExportFormatGenerator._checksum(None, payload) == expected
    assert len(expected) == 64


def test_checksum_resolves_module_level_hashlib(monkeypatch):
    """_checksum resolves hashlib from module globals (no per-call import)."""

    class _Stub:
        @staticmethod
        def sha256(data):
            class _Digest:
                def hexdigest(self):
                    return "hoisted-hashlib-sentinel"

            return _Digest()

    monkeypatch.setattr(export_formats, "hashlib", _Stub)
    assert (
        ExportFormatGenerator._checksum(None, b"anything")
        == "hoisted-hashlib-sentinel"
    )
