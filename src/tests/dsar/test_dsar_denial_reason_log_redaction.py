"""DSAR denial reasons are admin-supplied free text and must not reach the log.

``reason`` in ``DSARManager.deny_request`` is free text typed by the admin who
rejects a request. In practice it carries personal details (names, case notes,
contact info). The shared ``SanitizingFilter`` masks emails, credentials and
query secrets but deliberately leaves arbitrary prose alone, so the only thing
standing between that prose and a world-readable log file is the call site.

Regression pin for the ``logger.info(...)`` in ``src.core.dsar.manager`` that
used to interpolate ``reason`` straight into the rendered line.
"""

import logging
from unittest.mock import MagicMock, patch

from src.core.dsar.manager import DSARManager

# Deliberately free of emails, credential keys and query secrets: the shared
# SanitizingFilter must NOT neutralise this value, only the call site can.
_CANARY = "DSARDENY_PII_marker_555-0134_Alice_Merchant_free-text-reason"


class _PendingDB:
    """Minimal DB double that applies the guarded status UPDATE locally."""

    def __init__(self):
        self.row = {"id": 77, "user_id": 5, "status": "pending", "format": "json"}

    def fetch_one(self, query, params=None):
        return dict(self.row)

    def execute(self, query, params=None):
        if "status = 'denied'" in " ".join(str(query).lower().split()):
            self.row["status"] = "denied"
        return MagicMock(rowcount=1)


def test_dsar_denial_reason_not_written_to_log(caplog):
    mgr = DSARManager(_PendingDB())
    with (
        patch.object(mgr, "_get_audit_log", return_value=MagicMock()),
        patch.object(mgr, "_invalidate_cache"),
    ):
        with caplog.at_level(logging.INFO, logger="AppLogger"):
            result = mgr.deny_request(77, 99, _CANARY)

    assert result["status"] == "denied"
    rendered = "\n".join(rec.getMessage() for rec in caplog.records)
    assert _CANARY not in rendered, (
        "DSAR denial reason free text leaked verbatim into the application log"
    )
