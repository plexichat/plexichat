"""Pin: admin audit *writes* must not persist credentials from free-text fields.

``AdminLogger.log_action`` copies ``details``/``metadata`` from the admin action
straight into both the ``admin`` file log and the ``admin_audit_log`` database
row. Those fields are user-controlled (a ban reason, an approval note, a
federation peer id, a request-supplied details dict). The read side already
runs ``redact_secrets`` (cross-worker/dashboard/CSV readers), but a credential
pasted into an action is written to disk verbatim before any reader can help.

This canary drives the real sink with a credential in ``details`` and asserts it
is scrubbed on the way out. It fails on the unfixed code (secret present) and
pins the shared-scrubber routing once fixed, without dropping the surrounding
diagnostic text.
"""

import logging

from src.core.admin.logging import AdminLogEntry, AdminLogger
from src.core.telemetry.scrubbing import REDACTED

CANARY = "hunter2-CANARY-SECRET-998877"
DETAILS = f"reason=api_key={CANARY} keep-this-context"


class _FakeDB:
    """Capture the INSERT parameters the real writer hands to the DB."""

    def __init__(self):
        self.rows = []
        self.user_agent = None

    def column_exists(self, table, column):
        return True

    def execute(self, sql, params):
        self.rows.append((sql, params))


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def test_admin_audit_db_row_scrubs_credentials_in_details():
    db = _FakeDB()
    AdminLogger(file_logger=None).log_action(
        db,
        AdminLogEntry(admin_id=1, action="user.ban", details=DETAILS),
        log_to_file=False,
        log_to_db=True,
    )
    assert len(db.rows) == 1
    persisted = " ".join(str(value) for _, params in db.rows for value in params)
    assert CANARY not in persisted, (
        f"admin audit row leaked the credential: {persisted}"
    )
    assert f"api_key={REDACTED}" in persisted  # scrubbed in place, not dropped


def test_admin_audit_db_row_scrubs_credentials_in_metadata():
    db = _FakeDB()
    AdminLogger(file_logger=None).log_action(
        db,
        AdminLogEntry(
            admin_id=1,
            action="approval.note",
            metadata={"note": f"token={CANARY}", "count": 3},
        ),
        log_to_file=False,
        log_to_db=True,
    )
    assert len(db.rows) == 1
    persisted = " ".join(str(value) for _, params in db.rows for value in params)
    assert CANARY not in persisted, (
        f"admin audit row leaked the credential: {persisted}"
    )
    assert "count" in persisted  # benign field preserved


def test_admin_audit_file_line_scrubs_credentials_in_details():
    capture = _Capture()
    log = logging.getLogger(f"admin-audit-write-redaction.{id(object()):x}")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    log.addHandler(capture)
    try:
        AdminLogger(file_logger=log).log_action(
            None,
            AdminLogEntry(admin_id=1, action="user.ban", details=DETAILS),
            log_to_file=True,
            log_to_db=False,
        )
    finally:
        log.removeHandler(capture)
    assert len(capture.messages) == 1
    assert CANARY not in capture.messages[0], (
        f"admin audit file line leaked the credential: {capture.messages[0]}"
    )
    assert f"api_key={REDACTED}" in capture.messages[0]
