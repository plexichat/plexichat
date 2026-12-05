"""SECURITY: template creator authorization must require a genuine-int creator id.

``TemplateManager.get_template`` / ``get_template_by_id`` and the privileged
``delete_template`` / ``update_template`` paths compared ``creator_id`` (copied
verbatim by ``_row_to_template`` from the authoritative ``srv_templates`` row)
with ``==``/``!=`` against the caller's id. A malformed-but-coercible value
(float ``7.0`` or bool ``True``) compares equal to a *different* caller's
genuine integer id, so a stranger could read, rewrite or delete somebody
else's private template. Require a genuine int creator id and fail closed
otherwise; ``type()`` (not ``isinstance``) rejects bool, an int subclass.

Run with: pytest -n 0 src/tests/security/test_template_creator_strict_int.py
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.manager.template_ops import TemplateManager

CODE = "SEC-TPL-1"


def _manager(creator_id, is_public=False):
    """TemplateManager whose authoritative row carries a controlled creator id."""
    mgr = object.__new__(TemplateManager)
    row = {
        "id": 10,
        "name": "private",
        "description": None,
        "creator_id": creator_id,
        "source_server_id": None,
        "code": CODE,
        "usage_count": 0,
        "is_public": int(is_public),
        "created_at": 0,
        "updated_at": 0,
    }
    mgr._db = SimpleNamespace(
        fetch_one=lambda *a, **k: dict(row),
        execute=lambda *a, **k: SimpleNamespace(rowcount=1),
    )
    mgr._row_to_template = lambda r: SimpleNamespace(
        id=r["id"],
        creator_id=r["creator_id"],
        source_server_id=r["source_server_id"],
        code=r["code"],
    )
    mgr._log_audit = lambda *a, **k: None
    mgr._get_timestamp = lambda: 0
    return mgr


@pytest.mark.parametrize("coercible_creator, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_creator_cannot_delete_template(coercible_creator, actor_id):
    with pytest.raises(PermissionDeniedError):
        _manager(coercible_creator).delete_template(actor_id, CODE)


@pytest.mark.parametrize("coercible_creator, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_creator_cannot_update_template(coercible_creator, actor_id):
    with pytest.raises(PermissionDeniedError):
        _manager(coercible_creator).update_template(actor_id, CODE, name="Hijacked")


@pytest.mark.parametrize("coercible_creator, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_creator_cannot_read_private_template(coercible_creator, actor_id):
    mgr = _manager(coercible_creator)
    assert mgr.get_template(CODE, actor_id) is None
    assert mgr.get_template_by_id(10, actor_id) is None


def test_genuine_creator_still_allowed():
    mgr = _manager(7)
    assert mgr.get_template(CODE, 7) is not None
    assert mgr.get_template_by_id(10, 7) is not None
    assert mgr.update_template(7, CODE, name="Renamed") is not None
    assert mgr.delete_template(7, CODE) is True


def test_genuine_non_creator_still_denied():
    with pytest.raises(PermissionDeniedError):
        _manager(8).delete_template(7, CODE)
    assert _manager(8).get_template(CODE, 7) is None
