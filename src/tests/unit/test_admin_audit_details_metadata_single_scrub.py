"""PERF: one admin audit row scrubs a shared details/metadata payload once.

``log_admin_action`` records a mapping as *both* ``details`` (its JSON
encoding) and ``metadata`` (the mapping itself).  ``_scrub_entry`` used to run
the full secret scrubber over the same payload twice -- once as JSON text
(which parses it back and scrubs every value) and once as a mapping.  The sink
now scrubs the mapping once and rebuilds the details text from the scrubbed
mapping when the two fields are provably the same payload.

The work count is the number of marker-bearing inputs handed to
``scrub_text`` (the shared scrubber's per-string entry point), so the
reduction is observable without wall-clock timing.  The equivalence tests pin
that both sinks still persist the same redacted values, and the fallback
tests pin that a non-shared, oversized or very deep payload still takes the
historical two-pass scrub.
"""

from __future__ import annotations

import json

import pytest

import src.core.telemetry.scrubbing as scrubbing
from src.core.admin.logging import AdminLogEntry, AdminLogger, _scrub_entry

pytestmark = pytest.mark.unit

_MARKER = "perf-marker-" + ("x" * 64)


class _CountingScrubText:
    """Count marker-bearing strings that reach the shared scrubber."""

    def __init__(self, real, marker):
        self._real = real
        self._marker = marker
        self.hits = 0

    def __call__(self, text, *args, **kwargs):
        if self._marker in text:
            self.hits += 1
        return self._real(text, *args, **kwargs)


def _scrub_hits(entry, monkeypatch):
    counter = _CountingScrubText(scrubbing.scrub_text, _MARKER)
    monkeypatch.setattr(scrubbing, "scrub_text", counter)
    result = _scrub_entry(entry)
    return result, counter.hits


def _entry(details, metadata):
    return AdminLogEntry(
        admin_id=7,
        action="role.assign",
        target_type="admin",
        target_id=3,
        details=details,
        ip_address="203.0.113.7",
        metadata=metadata,
    )


def _marker_payload(depth=0):
    payload = {"blob": _MARKER}
    for _ in range(depth):
        payload = {"nested": payload}
    return payload


# ---------------------------------------------------------------------------
# Work count: the shared payload is scrubbed once
# ---------------------------------------------------------------------------


def test_shared_payload_is_scrubbed_once(monkeypatch):
    metadata = _marker_payload()
    result, hits = _scrub_hits(_entry(json.dumps(metadata), metadata), monkeypatch)

    # Before: details text, its parsed values, and the metadata mapping -> 3.
    assert hits == 1
    # The single pass still produced the redacted metadata view.
    assert result.metadata == metadata


# ---------------------------------------------------------------------------
# Equivalence: both sinks persist the same values as the two-pass scrub
# ---------------------------------------------------------------------------


def test_details_and_metadata_are_both_redacted(monkeypatch):
    metadata = {"token": "abc123", "keep": "v", "nested": {"password": "p"}}
    result, _ = _scrub_hits(_entry(json.dumps(metadata), metadata), monkeypatch)

    assert result.metadata == {
        "token": "[REDACTED]",
        "keep": "v",
        "nested": {"password": "[REDACTED]"},
    }
    # ``scrub_text`` canonicalises JSON input with sort_keys=True; the rebuilt
    # details text is byte-identical to that historical output.
    assert result.details == (
        '{"keep": "v", "nested": {"password": "[REDACTED]"}, "token": "[REDACTED]"}'
    )


def test_database_row_keeps_one_redacted_copy(monkeypatch):
    class _DB:
        def __init__(self):
            self.inserts = []

        def column_exists(self, table, column):
            return True

        def execute(self, sql, params=()):
            self.inserts.append((sql, tuple(params)))

    db = _DB()
    metadata = {"token": "abc123", "blob": _MARKER}
    AdminLogger(file_logger=None).log_action(
        db, _entry(json.dumps(metadata), metadata), log_to_file=False
    )

    assert len(db.inserts) == 1
    params = db.inserts[0][1]
    details_param = params[5]
    assert "abc123" not in details_param
    assert "[REDACTED]" in details_param


# ---------------------------------------------------------------------------
# Fallbacks: anything not provably the same payload keeps the two-pass scrub
# ---------------------------------------------------------------------------


def test_different_details_and_metadata_are_scrubbed_independently(monkeypatch):
    details = json.dumps({"blob": _MARKER, "token": "supersecret"})
    metadata = {"blob": _MARKER}
    result, hits = _scrub_hits(_entry(details, metadata), monkeypatch)

    assert hits == 3  # details text, its parsed values, metadata mapping
    assert "supersecret" not in result.details
    assert "[REDACTED]" in result.details


def test_deep_payload_falls_back_to_two_pass_scrub(monkeypatch):
    metadata = _marker_payload(depth=12)  # marker lands beyond the depth ceiling
    result, hits = _scrub_hits(_entry(json.dumps(metadata), metadata), monkeypatch)

    # Only the top-level details text reaches scrub_text: the historical pass
    # is still running (a derived details text would call it zero times), and
    # the depth bound cuts the marker exactly as before.
    assert hits == 1
    assert _MARKER not in result.details
    assert "[REDACTED]" in result.details


def test_oversized_details_falls_back(monkeypatch):
    metadata = {"blob": _MARKER + "q" * 5000}
    result, hits = _scrub_hits(_entry(json.dumps(metadata), metadata), monkeypatch)

    # The details text is truncated by scrub_text before parsing, so it cannot
    # be reconstructed from the mapping: the text and the mapping are each
    # scrubbed (2 marker-bearing scrub_text calls).
    assert hits == 2
    # The oversized value is itself truncated by the scrubber, as before.
    assert result.metadata["blob"].startswith(_MARKER)
    assert result.metadata["blob"].endswith("[TRUNCATED]")


def test_plain_text_details_keep_the_historical_scrub(monkeypatch):
    result, hits = _scrub_hits(
        _entry("reason=spam; token=abc123", {"message": "reason=spam"}), monkeypatch
    )

    assert hits == 0  # no marker anywhere; the plain-text pass still runs
    assert "abc123" not in result.details
