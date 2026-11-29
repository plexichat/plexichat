"""The harvester must cap collected rows before serializing an export.

Manual generation caps every collected category before building the artifact
bytes; the background harvester (the primary generation path) did not, so one
runaway collector query was fully pretty-printed for the quota gate before the
gate rejected it. This pins the bounded-work shape: the cap runs exactly once
and the serializer only ever sees the capped rows.
"""

from __future__ import annotations

from src.core.dsar import harvester as hv
from src.core.dsar.security import bound_export_data as real_cap


class _Cursor:
    rowcount = 1


class _DB:
    def execute(self, query, params=()):
        return _Cursor()

    def fetch_one(self, query, params=()):
        return None

    def fetch_all(self, query, params=()):
        return []


class _Collector:
    def __init__(self, *args, **kwargs):
        pass

    def collect_all(self, user_id):
        return {
            "user_id": user_id,
            "messages": [{"id": i, "body": "x" * 32} for i in range(10)],
        }


class _Generator:
    backend_name = "local"

    def __init__(self, *args, **kwargs):
        pass

    def generate_json(self, data, request_id, user_id):
        return "dsar/2026/01/dsar_1.json", "checksum", 16

    def delete(self, path):
        return True


class _Log:
    def log_event(self, *args, **kwargs):
        pass

    def log_deletion_event(self, *args, **kwargs):
        pass

    def log_export_event(self, *args, **kwargs):
        pass


def test_harvester_caps_rows_before_serialization(monkeypatch):
    calls = {"cap": 0, "serialized_rows": None}

    def _cap(data, max_rows=2):
        calls["cap"] += 1
        return real_cap(data, max_rows=max_rows)

    def _envelope(data, request_id, user_id, generated_at):
        calls["serialized_rows"] = len(data["messages"])
        return b"{}"

    monkeypatch.setattr(hv, "assert_export_subject_active", lambda *a, **k: None)
    monkeypatch.setattr(hv, "_export_subject_is_active", lambda *a, **k: True)
    monkeypatch.setattr(hv, "DataCollector", _Collector)
    monkeypatch.setattr(hv, "bound_export_data", _cap)
    monkeypatch.setattr(hv, "build_json_envelope_bytes", _envelope)
    monkeypatch.setattr(hv, "assert_export_ready", lambda *a, **k: None)
    monkeypatch.setattr(hv, "ExportFormatGenerator", _Generator)

    import src.core.dsar.audit_log as audit_log_module

    monkeypatch.setattr(audit_log_module, "DSARLog", _Log)

    harvester = hv.DSARHarvester(_DB())
    harvester._process_request({"id": 123, "user_id": 7, "format": "json"})

    assert calls["cap"] == 1, "harvester must cap collected data exactly once"
    assert calls["serialized_rows"] == 2, (
        "the serializer must only see capped rows, got "
        f"{calls['serialized_rows']}"
    )
