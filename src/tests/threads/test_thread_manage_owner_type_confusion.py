"""Thread-management ownership gate must reject a malformed owner row.

``ThreadPermissionMixin.can_manage_thread`` is the choke point for archive,
unarchive, lock, unlock, rename, delete and thread-membership changes.  It
granted full management whenever ``thread.owner_id == user_id``.  Both values
are authoritative: ``owner_id`` comes from the ``thread_threads`` row, ``user_id``
from the authenticated principal.  A malformed-but-coercible owner id in that
row (a float such as ``1.0``, or ``True``) compares equal to a non-owner's
integer id, so the loose ``==`` handed that caller owner-level authority over a
thread they do not own.  Only a genuine ``int`` owner id may prove ownership.
"""

from types import SimpleNamespace

import src.core.threads.manager.permissions as permissions_mod
from src.core.threads.manager import ThreadManager


def _manager(monkeypatch, owner_id):
    """Manager whose thread row has the given (possibly malformed) owner id."""
    db = SimpleNamespace(fetch_one=lambda *a, **k: None, fetch_all=lambda *a, **k: [])
    mgr = ThreadManager(db)
    thread = SimpleNamespace(
        id=10,
        owner_id=owner_id,
        server_id=20,
        channel_id=30,
        thread_type=None,
    )
    monkeypatch.setattr(
        permissions_mod, "_get_thread_internal", lambda *a, **k: thread
    )
    # Isolate the ownership branch: visibility is granted, and no servers
    # module is wired, so a non-owner can only ever be granted by the gate
    # under test itself (not by a permission fallback).
    monkeypatch.setattr(
        ThreadManager, "_can_view_thread_row", lambda self, uid, row: True
    )
    mgr._servers = None
    return mgr


def test_float_owner_row_does_not_grant_management(monkeypatch):
    """A float owner id must not authorize a non-owner whose id it coerces to."""
    mgr = _manager(monkeypatch, owner_id=1.0)
    # Pre-fix: ``1.0 == 1`` is True -> the gate returns True and grants
    # management of a thread the caller does not own.
    assert mgr.can_manage_thread(1, 10) is False


def test_bool_owner_row_does_not_grant_management(monkeypatch):
    """A bool owner id (True == 1) must not authorize a non-owner either."""
    mgr = _manager(monkeypatch, owner_id=True)
    # Pre-fix: ``True == 1`` is True -> authority granted.
    assert mgr.can_manage_thread(1, 10) is False


def test_genuine_int_owner_row_still_grants_management(monkeypatch):
    """Control: a genuine integer owner id still grants management."""
    mgr = _manager(monkeypatch, owner_id=1)
    assert mgr.can_manage_thread(1, 10) is True


def test_other_genuine_int_id_is_denied(monkeypatch):
    """Control: a different, well-formed user id is denied as before."""
    mgr = _manager(monkeypatch, owner_id=5)
    assert mgr.can_manage_thread(6, 10) is False
