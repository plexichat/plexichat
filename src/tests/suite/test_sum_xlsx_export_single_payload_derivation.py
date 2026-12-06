"""XLSX export derives the serialized payload once per request.

``export_xlsx`` saves the openpyxl workbook into one ``BytesIO`` and hands the
same byte string to two sinks: the fail-closed import-cap check and the base64
``content`` field. It then recomputed ``size`` by base64-decoding ``content``
back into bytes it already held. On a large-but-legal workbook (the documented
~23 MB export) that is a second full buffer copy plus a second full base64
transform on the request path, purely to recover a length already available.

Hoist the buffer's byte string once and derive ``size`` from it, so the payload
is serialized/copied once and never decoded back just to be measured.
"""

import base64

import pytest

from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables

pytestmark = pytest.mark.unit


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def test_export_xlsx_derives_payload_once(db, two_users, server_manager, monkeypatch):
    owner, _ = two_users
    manager = _manager(db, server_manager)
    wb = manager.create_workbook(owner.id, "xlsx single derivation")
    wb_id = int(wb["id"])
    sheet_id = int(wb["sheets"][0]["id"])
    rev = int(manager.get_workbook(owner.id, wb_id)["current_revision"])
    manager.apply_operation(
        owner.id,
        wb_id,
        sheet_id,
        "op-cells",
        "set_cell",
        rev,
        [
            {"row": r, "column": c, "value": f"r{r}c{c}", "value_type": "text"}
            for r in range(3)
            for c in range(3)
        ],
    )

    real_b64decode = base64.b64decode
    calls = {"n": 0}

    def counting_b64decode(*args, **kwargs):
        calls["n"] += 1
        return real_b64decode(*args, **kwargs)

    monkeypatch.setattr(base64, "b64decode", counting_b64decode)
    result = manager.export_xlsx(owner.id, wb_id)

    # Scalar/attribute assertions only: the exported size is derived from the
    # already-held bytes, never by decoding the base64 string back again.
    assert calls["n"] == 0, (
        f"export_xlsx re-derived the payload from its base64 form "
        f"{calls['n']} time(s); expected 0"
    )
    assert isinstance(result["content"], str)
    assert len(result["content"]) > 0
    assert result["size"] == len(real_b64decode(result["content"]))
