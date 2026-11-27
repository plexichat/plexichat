"""PERF-ZA126: an unchanged generic user-settings save is a no-op.

``SettingsManager.set`` used to SELECT only ``id, created_at`` and then issue
``UPDATE user_settings SET value=?, updated_at=? ...`` on every call. The HTTP
PUT handler then evicts ``user_settings_all_api``/``user_setting_api`` and the
profile-visibility cache unconditionally, so the very next GET rebuilds them.
A client that re-sends an identical preference (autosave, retry, page reload)
therefore rewrote the row and rebuilt the caches on every request for no
value change.

Asserts are scalar (statement counts, invalidation counts, stored columns).
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src.api.middleware.authentication import TokenInfo
from src.api.routes import settings as settings_route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType


COLS = "value, created_at, updated_at"


def _token(uid=4242):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _spy_updates(monkeypatch, db):
    original_execute = db.execute
    updates = []

    def execute(sql, params=()):
        if " ".join(str(sql).upper().split()).startswith("UPDATE USER_SETTINGS SET"):
            updates.append(tuple(params))
        return original_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)
    return updates


def _row(db, uid, key):
    return db.fetch_one(
        "SELECT value, created_at, updated_at FROM user_settings "
        "WHERE user_id = ? AND key = ?",
        (uid, key),
    )


def test_unchanged_user_setting_write_is_noop(
    settings_manager, db, test_user, monkeypatch
):
    """Re-saving the stored value must not rewrite the row or bump updated_at."""
    uid = test_user.id
    key = "za126_theme"
    settings_manager.set_setting(uid, key, "dark")

    before = _row(db, uid, key)
    assert before is not None

    updates = _spy_updates(monkeypatch, db)

    result = settings_manager.set_setting(uid, key, "dark")

    assert updates == [], "unchanged setting must not rewrite the row"
    assert result.value == "dark"
    assert result.updated_at == before["updated_at"], "updated_at must stay stable"
    assert result.created_at == before["created_at"]
    after = _row(db, uid, key)
    assert after is not None
    assert after["updated_at"] == before["updated_at"]


def test_changed_user_setting_still_persists_once(
    settings_manager, db, test_user, monkeypatch
):
    """A real value change still writes exactly once and advances updated_at."""
    uid = test_user.id
    key = "za126_language"
    settings_manager.set_setting(uid, key, "en")

    before = _row(db, uid, key)
    assert before is not None

    updates = _spy_updates(monkeypatch, db)

    result = settings_manager.set_setting(uid, key, "fr")

    assert len(updates) == 1, "a real change must write exactly once"
    assert result.value == "fr"
    assert result.updated_at >= before["updated_at"]
    after = _row(db, uid, key)
    assert after["value"] == "fr"


def test_identical_put_skips_cache_invalidation(monkeypatch):
    """An identical PUT must not evict the cached GETs (and force a rebuild)."""
    tok = _token(77)
    stored = SimpleNamespace(key="theme", value="dark", created_at=1, updated_at=2)
    module = MagicMock()
    module.get_one.return_value = stored

    with (
        patch("src.api.routes.settings.api.get_settings", return_value=module),
        patch(
            "src.api.routes.settings._invalidate_user_settings_cache"
        ) as invalidate_all,
        patch(
            "src.api.routes.settings._invalidate_feature_caches"
        ) as invalidate_features,
    ):
        resp = asyncio.run(
            settings_route.set_setting(
                key="theme",
                body=SimpleNamespace(value="dark"),
                current_user=tok,
            )
        )

    module.set_setting.assert_not_called()
    invalidate_all.assert_not_called()
    invalidate_features.assert_not_called()
    assert resp.value == "dark"
    assert resp.created_at == 1
    assert resp.updated_at == 2


def test_changed_put_still_writes_and_invalidates(monkeypatch):
    """A real PUT still writes once and invalidates both read caches."""
    tok = _token(78)
    stored = SimpleNamespace(key="theme", value="dark", created_at=1, updated_at=2)
    written = SimpleNamespace(key="theme", value="light", created_at=1, updated_at=3)
    module = MagicMock()
    module.get_one.return_value = stored
    module.set_setting.return_value = written

    with (
        patch("src.api.routes.settings.api.get_settings", return_value=module),
        patch(
            "src.api.routes.settings._invalidate_user_settings_cache"
        ) as invalidate_all,
        patch(
            "src.api.routes.settings._invalidate_feature_caches"
        ) as invalidate_features,
    ):
        resp = asyncio.run(
            settings_route.set_setting(
                key="theme",
                body=SimpleNamespace(value="light"),
                current_user=tok,
            )
        )

    module.set_setting.assert_called_once_with(tok.user_id, "theme", "light")
    assert invalidate_all.call_count == 1
    assert invalidate_features.call_count == 1
    assert resp.value == "light"
