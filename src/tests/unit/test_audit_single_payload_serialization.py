"""PERF-ZA94: one audit append derives the large payload once, not three times.

``AuditChain.append`` used to fully serialize the (potentially large) payload
three times per call: once for the 16 KB size gate, once to build ``content``
for the HMAC chain checksum, and once more for the canonical on-disk record.
The write now reuses the single canonical encoding for all three purposes.

The test counts every module-local ``json.dumps`` whose output contains a
distinctive marker embedded in the payload, so the redundant passes are
observable without wall-clock timing.
"""

from __future__ import annotations

import json

import pytest

from src.core.telemetry import audit as audit_mod
from src.core.telemetry.audit import AuditChain

pytestmark = pytest.mark.unit

_MARKER = "za94-" + ("x" * 2048)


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


def _chain(tmp_path):
    return AuditChain(
        str(tmp_path / "audit.jsonl"),
        head_path=str(tmp_path / "audit.jsonl.head"),
        durable=False,
    )


def test_append_derives_large_payload_once(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(audit_mod, "json", _CountingJSON(json, _MARKER, calls))

    chain = _chain(tmp_path)
    chain.append(
        "user.bulk_action",
        42,
        details={"blob": _MARKER, "items": [{"i": i} for i in range(32)]},
    )

    assert len(calls) == 1, (
        "one audit append fully serialized the large payload "
        f"{len(calls)} time(s); the size gate, chained checksum and on-disk "
        "record must share a single derivation"
    )


def test_single_derivation_preserves_chain_and_bytes(tmp_path):
    chain = _chain(tmp_path)
    details = {"blob": _MARKER, "items": [{"i": i} for i in range(8)]}
    chain.append(
        "user.bulk_action",
        42,
        details=details,
    )

    ok, count, err = chain.verify_chain()
    assert (ok, count, err) == (True, 1, None)

    line = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").strip()
    # The on-disk line is still the canonical record encoding.
    assert line == json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"))
    record = json.loads(line)
    assert record["entry"]["payload"]["details"] == details
