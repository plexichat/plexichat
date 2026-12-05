"""Report reason free text must not be written verbatim to the application log.

``reason`` is a user-supplied free-text field. In practice reporters quote the
reported message and paste personal details (names, phone numbers, addresses)
into it. The shared log sanitizer masks emails, credentials and query secrets,
but deliberately leaves arbitrary free text alone -- so the only thing standing
between a reporter's prose and a world-readable log file is the call site.

Regression pin for the ``logger.info(...)`` calls in ``src.core.reports`` that
used to interpolate ``reason`` straight into the rendered line.
"""

import logging

from src.core import reports


class _FakeDB:
    def execute(self, *args, **kwargs):
        return None


_SENSITIVE = "REPORT_PII_marker_555-0134_Alice_Merchant_quoted-message-body"


def _install(monkeypatch):
    monkeypatch.setattr(reports, "_db", _FakeDB())
    monkeypatch.setattr(reports, "_messaging", None)
    monkeypatch.setattr(reports, "_setup_complete", True)


def _rendered(caplog):
    return "\n".join(rec.getMessage() for rec in caplog.records)


def test_message_report_reason_not_written_to_log(monkeypatch, caplog):
    _install(monkeypatch)

    with caplog.at_level(logging.INFO, logger="AppLogger"):
        reports.report_message(
            reporter_id=11,
            message_id=22,
            channel_id=33,
            reason=_SENSITIVE,
            category="spam",
        )

    assert _SENSITIVE not in _rendered(caplog), (
        "report reason free text leaked verbatim into the application log"
    )


def test_user_report_reason_not_written_to_log(monkeypatch, caplog):
    _install(monkeypatch)

    with caplog.at_level(logging.INFO, logger="AppLogger"):
        reports.report_user(
            reporter_id=11,
            reported_user_id=44,
            reason=_SENSITIVE,
            category="spam",
        )

    assert _SENSITIVE not in _rendered(caplog), (
        "report reason free text leaked verbatim into the application log"
    )
