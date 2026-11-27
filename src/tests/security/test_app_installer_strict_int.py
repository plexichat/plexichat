"""App-uninstall installer gate must reject a malformed installer row.

``InstallationMixin.uninstall_application`` gated on a loose
``int(installer_id) == int(user_id)`` comparison against the authoritative
``app_installations.installer_id`` column. That column is written verbatim
from the caller's ``installer_id`` at install time, so a malformed-but-coercible
value (a float id such as ``100.0``, ``True``, numeric text like ``"100"``, or
a truncating ``5.9``) coerces to a non-installer's integer id, letting a
stranger remove an application from a server they neither installed onto nor
manage. Only a genuine integer id from the authoritative row may attest to
installer authority; ``type()`` (not ``isinstance``) also rejects ``bool``.

Run with::

    pytest src/tests/security/test_app_installer_strict_int.py -q -n 0
"""

from types import SimpleNamespace

import pytest

from src.core.applications.exceptions import PermissionDeniedError
from src.core.applications.manager.installations import InstallationMixin

pytestmark = pytest.mark.unit

_APP_ID = 10
_SERVER_ID = 20
_REAL_INSTALLER_ID = 999


class _Cursor:
    rowcount = 1


class _DB:
    def __init__(self, installer_value):
        self.installer_value = installer_value
        self.writes = []

    def fetch_one(self, query, params=None):
        if "app_installations" in query:
            return {"id": 1, "installer_id": self.installer_value}
        return None

    def fetch_all(self, query, params=None):
        return []

    def execute(self, query, params=None):
        self.writes.append((query, params))
        return _Cursor()


class _Service(InstallationMixin):
    """Minimal mixin host: supplies the authoritative installation row."""

    def __init__(self, installer_value):
        self._db = _DB(installer_value)
        self._servers = None  # server.manage half cannot grant -> fail closed

    def get_application(self, application_id):
        return None


# (malformed value stored in app_installations.installer_id, attacker id).
# In every case int(stored) == attacker while the real installer is
# _REAL_INSTALLER_ID, so the old loose coercion grants uninstall authority.
_MALFORMED = [
    (100.0, 100),
    (True, 1),
    ("100", 100),
    (" 100 ", 100),
    (5.9, 5),
]


@pytest.mark.parametrize("installer_value, attacker_id", _MALFORMED)
def test_malformed_installer_row_denies_uninstall(installer_value, attacker_id):
    svc = _Service(installer_value)
    with pytest.raises(PermissionDeniedError):
        svc.uninstall_application(_APP_ID, _SERVER_ID, attacker_id)
    assert svc._db.writes == [], "a non-installer uninstall was committed"


def test_genuine_int_installer_still_uninstalls():
    """Non-vacuity: a genuine integer installer row retains authority."""
    svc = _Service(_REAL_INSTALLER_ID)
    assert svc.uninstall_application(_APP_ID, _SERVER_ID, _REAL_INSTALLER_ID) is True
    assert len(svc._db.writes) == 1


def test_non_installer_integer_row_still_denied():
    """Non-vacuity: a well-formed row for another installer still denies."""
    svc = _Service(_REAL_INSTALLER_ID)
    with pytest.raises(PermissionDeniedError):
        svc.uninstall_application(_APP_ID, _SERVER_ID, 100)
    assert svc._db.writes == []
