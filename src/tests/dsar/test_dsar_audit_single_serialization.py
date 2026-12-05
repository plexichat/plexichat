"""PERF-ZA101: one DSAR audit append derives the large entry once, not twice.

``DSARLog.log_event`` used to fully serialize the (potentially large,
metadata-bearing) entry twice per append: once for the chained checksum
preimage and once for the canonical on-disk record. The write now reuses the
single canonical encoding. The test counts every module-local ``json.dumps``
whose output contains a distinctive marker embedded in the metadata, so the
redundant pass is observable without wall-clock timing.
"""

from __future__ import annotations

import json

import pytest

from src.core.dsar import audit_log as dsar_audit_mod
from src.core.dsar.audit_log import DSARLog

pytestmark = pytest.mark.unit

_MARKER = "za101-" + ("x" * 2048)


class _CountingJSON:
    """Proxy for the module's ``json`` that records marker-bearing dumps."""

    def __init__(self, real, marker, calls):
        self._real = real
        self._marker = marker
        self._calls = calls

    def dumps(self, *args, **kwargs):
        text = self._real.dumps(*args, **kwargs)
        if self._marker in text:
            self._calls.append(text)
        return text

    def __getattr__(self, name):
        return getattr(self._real, name)


def _log(tmp_path):
    return DSARLog(file_path=str(tmp_path / "dsar-audit.jsonl"))


def test_log_event_derives_large_entry_once(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(dsar_audit_mod, "json", _CountingJSON(json, _MARKER, calls))

    log = _log(tmp_path)
    log.log_event(
        42,
        "EXPORTED",
        "dsar_request:9",
        {"blob": _MARKER, "items": [{"i": i} for i in range(32)]},
    )

    assert len(calls) == 1, (
        "one DSAR audit append fully serialized the large entry "
        f"{len(calls)} time(s); the chained checksum and the on-disk record "
        "must share a single derivation"
    )


def test_single_derivation_preserves_checksum_and_chain(tmp_path):
    log = _log(tmp_path)
    metadata = {"blob": _MARKER, "items": [{"i": i} for i in range(8)]}
    checksum = log.log_event(42, "EXPORTED", "dsar_request:9", metadata)

    assert log.verify_chain() == (True, 1, None)
    line = (tmp_path / "dsar-audit.jsonl").read_text(encoding="utf-8").strip()
    entry = json.loads(line)
    assert entry["checksum"] == checksum
    assert entry["metadata"]["blob"] == _MARKER
