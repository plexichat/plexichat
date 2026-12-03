"""Installing an application requires server.manage authorization.

The public ``install_application`` core API used to accept an ``installer_id``
and write it straight into ``app_installations`` with no object-level check, so
any internal caller could install into a server the installer did not manage.
These tests pin the core-boundary gate: a non-manager is denied before any
INSERT is issued, a manager is allowed, and a manager-less wiring preserves
internal callers that cannot evaluate the permission half.
"""

import pytest

from src.core.applications.exceptions import PermissionDeniedError
from src.core.applications.manager.installations import InstallationMixin

pytestmark = pytest.mark.unit

APP_ID = 1234
SERVER_ID = 5678
INSTALLER_ID = 9100
STRANGER_ID = 9200


class _App:
    allowed_scopes = None
    bot_id = None


class _Cursor:
    rowcount = 1


class _DB:
    def __init__(self):
        self.inserts = []

    def fetch_one(self, query, params=()):
        if "FROM app_installations" in query:
            return None
        return {"id": 1}

    def fetch_all(self, query, params=()):
        return []

    def execute(self, query, params=()):
        self.inserts.append((query, params))
        return _Cursor()


class _ServersStub:
    def __init__(self, allowed):
        self.allowed = allowed
        self.checked = []

    def has_permission(self, user_id, server_id, permission):
        self.checked.append((user_id, server_id, permission))
        assert permission == "server.manage"
        return self.allowed


def _manager(servers):
    mgr = object.__new__(InstallationMixin)
    mgr._db = _DB()
    mgr._servers = servers
    mgr.get_application = lambda _app_id: _App()
    mgr._generate_id = lambda: 555_001
    mgr._get_timestamp = lambda: 1_700_000_000_000
    return mgr


def test_non_manager_cannot_install():
    servers = _ServersStub(allowed=False)
    mgr = _manager(servers)
    with pytest.raises(PermissionDeniedError):
        mgr.install_application(APP_ID, SERVER_ID, STRANGER_ID, scopes=["bot"])
    assert mgr._db.inserts == [], "a denied install must not issue an INSERT"
    assert servers.checked == [(STRANGER_ID, SERVER_ID, "server.manage")]


def test_manager_can_install():
    servers = _ServersStub(allowed=True)
    mgr = _manager(servers)
    installation = mgr.install_application(
        APP_ID, SERVER_ID, INSTALLER_ID, scopes=["bot"]
    )
    assert installation.installer_id == INSTALLER_ID
    assert len(mgr._db.inserts) == 1
    assert servers.checked == [(INSTALLER_ID, SERVER_ID, "server.manage")]


def test_no_servers_module_preserves_internal_callers():
    mgr = _manager(None)
    installation = mgr.install_application(
        APP_ID, SERVER_ID, INSTALLER_ID, scopes=["bot"]
    )
    assert installation.installer_id == INSTALLER_ID
    assert len(mgr._db.inserts) == 1
