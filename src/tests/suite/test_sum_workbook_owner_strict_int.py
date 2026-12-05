"""PlexiSum owner-level workbook gates must reject coercible owner rows.

The authoritative ``sum_workbooks.owner_id`` column was compared with
``int(workbook["owner_id"]) == uid`` in ``_require_workbook_owner``,
``_authorize`` and ``_viewer_permissions``. A malformed-but-coercible value
(``7.0``, ``True``, ``"7"``, ``5.9``) laundered into a non-owner's id, granting
workbook delete/restore, ACL (grant) changes and owner-level edit access.
Only a genuine integer owner id may attest to ownership.

Run with::

    pytest src/tests/suite/test_sum_workbook_owner_strict_int.py -q -n 0
"""

import pytest

from src.core.suite.sum._shared import SumPermissionError
from src.core.suite.sum.manager_base import SumManagerBase

pytestmark = pytest.mark.unit

# (coercible sum_workbooks.owner_id, non-owner caller id). Every case is
# accepted by the old int()-coercing gate and must be denied after the fix.
_MALFORMED = [
    (100.0, 100),
    (True, 1),
    ("100", 100),
    (" 100 ", 100),
    (5.9, 5),
]


class _DB:
    def fetch_one(self, query, params=None):
        return None

    def fetch_all(self, query, params=None):
        return []


def _manager():
    mgr = SumManagerBase.__new__(SumManagerBase)
    mgr._db = _DB()
    mgr._servers = None
    return mgr


def _workbook(owner_value):
    return {"id": 1, "owner_id": owner_value, "scope": "personal", "server_id": None}


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denied_by_owner_gate(owner_value, attacker_id):
    mgr = _manager()
    with pytest.raises(SumPermissionError):
        mgr._require_workbook_owner(_workbook(owner_value), attacker_id)


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denied_by_authorize(owner_value, attacker_id):
    mgr = _manager()
    with pytest.raises(SumPermissionError):
        mgr._authorize(_workbook(owner_value), attacker_id, mutation=True)


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_not_treated_as_viewer_owner(owner_value, attacker_id):
    mgr = _manager()
    perms = mgr._viewer_permissions(attacker_id, 1, workbook=_workbook(owner_value))
    assert perms["can_edit"] is False


def test_genuine_owner_still_authorized():
    mgr = _manager()
    assert mgr._require_workbook_owner(_workbook(999), 999) is None
    mgr._authorize(_workbook(999), 999, mutation=True)
    assert mgr._viewer_permissions(999, 1, workbook=_workbook(999))["can_edit"] is True
