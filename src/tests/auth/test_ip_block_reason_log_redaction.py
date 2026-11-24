"""IP-block reasons are admin-supplied free text and must not reach the log.

``reason`` in ``IpBlacklistMixin.block_ip`` is free text typed by an admin in
the IP-management form (``IPBlockRequest.reason``, up to 500 chars). In practice
it carries personal details (names, case notes, contact info). The shared
``SanitizingFilter`` masks emails, credentials and query secrets but deliberately
leaves arbitrary prose alone, so the only thing standing between that prose and
a world-readable log file is the call site.

Regression pin for the ``logger.info(...)`` in
``src.core.auth.managers.ip_blacklist`` that used to interpolate ``reason``
straight into the rendered line.

Run with::

    pytest src/tests/auth/test_ip_block_reason_log_redaction.py -q -n 0
"""

import logging
from unittest.mock import MagicMock, patch

from src.core.auth.managers.ip_blacklist import IpBlacklistMixin

# Deliberately free of emails, credential keys, query secrets and control
# characters: the shared SanitizingFilter must NOT neutralise this value, only
# the call site can. Serves as a non-vacuous canary.
_CANARY = "IPBLOCK_PII_marker_555-0134_Alice_Merchant_free-text-reason"
_TARGET = "198.51.100.77"


class _FakeCrypto:
    def fast_blind_index(self, data, scope):
        return f"idx:{data.strip().lower()}"

    def legacy_fast_blind_index(self, data, scope):
        return ""

    def encrypt_data(self, data, context=None):
        return f"enc:{data}"


class _FakeDB:
    def upsert(self, *args, **kwargs):
        return True


def _mixin():
    mixin = object.__new__(IpBlacklistMixin)
    mixin._db = _FakeDB()
    mixin.crypto = _FakeCrypto()
    mixin._get_timestamp = lambda: 1_000_000
    return mixin


def test_ip_block_reason_not_written_to_log(caplog):
    mgr = _mixin()
    with patch(
        "src.core.auth.managers.ip_blacklist.invalidate_pattern",
        return_value=MagicMock(),
    ):
        with caplog.at_level(logging.INFO, logger="AppLogger"):
            assert mgr.block_ip(_TARGET, reason=_CANARY, blocked_by=99) is True

    rendered = "\n".join(rec.getMessage() for rec in caplog.records)
    assert _CANARY not in rendered, (
        "IP-block reason free text leaked verbatim into the application log"
    )
