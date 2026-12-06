"""The admin user-feature read must reject a malformed id at the boundary.

``GET /admin/users/{user_id}/features`` parses its path id with
``_feature_user_id`` only *after* the DB-backed ``users.read`` scope gate and
the features-module availability check. Both gates fail closed (403 / 500), so
an out-of-range or non-numeric id used to get a state-dependent answer: 400
when the caller happened to hold the scope and the module was wired, 403 or
500 otherwise. That is an inconsistent 400 contract keyed on DB/module state.

This pin uses a sentinel DB whose every accessor raises and records the attempt,
plus a sentinel features module, so it fails if the handler touches either
before rejecting the malformed id. It is non-vacuous: against the unfixed
handler the scope gate consults the sentinel and the assertion sees 403 instead
of 400.
"""

import asyncio
from typing import Any

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.features import tier_features
from src.api.routes.features.tier_features import get_user_features
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.unit

MALFORMED_USER_ID = "99000000000000000000"  # past the 64-bit snowflake ceiling
ADMIN_ID = 900


def _admin() -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="admin",
        account_id=ADMIN_ID,
        user_id=ADMIN_ID,
        session_id=None,
        permissions={"administrator": True, "admin.*": True},
        rate_limit_tier="staff",
        expires_at=None,
        username="admin",
        account_type=AccountType.SYSTEM,
    )


class _Sentinel:
    """Any DB/module accessor is a boundary-ordering violation."""

    def __init__(self, touched: list[str]) -> None:
        self._touched = touched

    def __getattr__(self, name: str) -> Any:
        self._touched.append(name)
        raise AssertionError(f"accessor {name!r} touched before boundary validation")


@pytest.mark.parametrize("raw_id", [MALFORMED_USER_ID, "-1", "abc"])
def test_malformed_user_id_rejected_before_db_scope_gate(monkeypatch, raw_id):
    db_touched: list[str] = []
    module_touched: list[str] = []

    monkeypatch.setattr(api, "get_db", lambda: _Sentinel(db_touched))
    monkeypatch.setattr(
        tier_features, "_get_features_module", lambda: _Sentinel(module_touched)
    )
    monkeypatch.setattr(
        tier_features,
        "_user_exists",
        lambda uid: (_ for _ in ()).throw(
            AssertionError("_user_exists called before boundary validation")
        ),
    )

    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_user_features(raw_id, _admin()))

    assert exc.value.status_code == 400
    assert exc.value.detail["error"]["code"] == 400
    assert db_touched == [], "DB accessor consulted before the id was validated"
    assert module_touched == [], "features module touched before the id was validated"
