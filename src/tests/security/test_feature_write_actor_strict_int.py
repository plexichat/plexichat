"""SECURITY: core feature-write actor/target ids must be genuine ints.

``set_user_features`` is a public core helper callable directly (no HTTP
validation layer). Its ``admin_id`` is stored verbatim into
``user_features.granted_by`` and ``user_id`` into ``user_features.user_id``
(INTEGER affinity promotes ``True`` -> 1, ``"7"`` -> 7, ``7.9`` -> 7), so a
coercible non-int from a direct caller attributes a privileged feature
mutation to a *different, real* account. Canonical decimal strings (the HTTP
layer's ``SnowflakeID``) are normalised to int, not rejected; ``0`` stays
valid as the internal/system actor.

Run with: pytest -n 0 src/tests/security/test_feature_write_actor_strict_int.py
"""

import pytest

from src.api.schemas.common import SnowflakeID
from src.core import features

pytestmark = pytest.mark.unit

MAX_ID = 2**63 - 1


class _CaptureDB:
    def __init__(self):
        self.rows = []

    def execute(self, sql, params=()):
        self.rows.append((sql, tuple(params)))


class _Sentinel:
    pass


@pytest.fixture(autouse=True)
def _capture(monkeypatch):
    db = _CaptureDB()
    monkeypatch.setattr(features, "_get_db", lambda: db)
    calls = []

    def _fake_get(uid):
        calls.append(uid)
        return None if len(calls) == 1 else _Sentinel()

    monkeypatch.setattr(features, "get_user_features", _fake_get)
    return db


def _insert_params(db):
    return next(p for sql, p in db.rows if "INSERT INTO user_features" in sql)


def test_canonical_ids_normalised_to_int_before_write(_capture):
    features.set_user_features(
        SnowflakeID("9007199254740993"), admin_id=SnowflakeID("7")
    )
    params = _insert_params(_capture)
    # (id, user_id, tier, badges, granted_by, granted_at, expires_at, notes)
    assert params[1] == 9007199254740993 and type(params[1]) is int
    assert params[4] == 7 and type(params[4]) is int


def test_system_actor_zero_allowed(_capture):
    features.set_user_features(100, admin_id=0)
    assert _insert_params(_capture)[4] == 0


@pytest.mark.parametrize(
    "bad",
    [True, False, 7.9, 7.0, -1, MAX_ID + 1, None, b"7", [7], " 7 ", "7.0", "7x", ""],
)
def test_coercible_target_rejected_before_any_write(_capture, bad):
    with pytest.raises(ValueError):
        features.set_user_features(bad, admin_id=1)
    assert _capture.rows == []


@pytest.mark.parametrize(
    "bad",
    [True, False, 7.9, 7.0, -1, MAX_ID + 1, None, b"7", [7], " 7 ", "7.0", "7x", ""],
)
def test_coercible_actor_rejected_before_any_write(_capture, bad):
    with pytest.raises(ValueError):
        features.set_user_features(100, admin_id=bad)
    assert _capture.rows == []
