"""User-chosen application names must not reach the application log verbatim.

``name`` in ``ApplicationManager.create_application`` is free text chosen by the
owning user. In practice it carries personal details (real names, handles,
project descriptions). The shared log sanitizer masks emails, credentials and
query secrets but deliberately leaves arbitrary prose alone, so the only thing
standing between a user's name and a world-readable log file is the call site.

Regression pin for the ``logger.info(...)`` in
``src.core.applications.manager.application_crud`` that used to interpolate
``name`` straight into the rendered line.
"""

import logging

# Deliberately free of emails, credential keys and query secrets: the shared
# SanitizingFilter must NOT neutralise this value, only the call site can.
_CANARY = "APPNAME_PII_marker_555-0134_Alice_Merchant_user-chosen-name"


def _rendered(caplog):
    return "\n".join(rec.getMessage() for rec in caplog.records)


def test_application_name_not_written_to_log(db, app_manager, test_user, caplog):
    with caplog.at_level(logging.INFO, logger="AppLogger"):
        app = app_manager.create_application(
            owner_id=test_user.id,
            name=_CANARY,
        )

    assert app is not None
    assert _CANARY not in _rendered(caplog), (
        "application-name free text leaked verbatim into the application log"
    )
