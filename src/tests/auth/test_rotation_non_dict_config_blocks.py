"""Session-id rotation must not crash on non-dict config blocks.

``RotationMixin.rotate_session_id`` is reachable from every privilege
transition (2FA enable/disable, password/email change) and re-reads the
``sessions`` block to apply the absolute lifetime ceiling. It was the last
direct ``self._config.get("sessions", {}).get(...)`` in the session package:
a non-dict block (``None``/str/list/int/bool) or a non-dict ``_config``
raised ``AttributeError`` mid-rotation, even though every sibling verifier,
refresh and create path resolves the same block through
``dict_config_block`` and ``absolute_session_expired`` already bounds the
hour value itself. Malformed containers must fall back to ``{}`` (no
absolute cap), while a legitimate dict keeps applying its configured cap.

Run with: pytest -n 0 src/tests/auth/test_rotation_non_dict_config_blocks.py
"""

import time
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenExpiredError

pytestmark = [pytest.mark.unit, pytest.mark.auth]

_HOUR_MS = 3600 * 1000


def _register_and_login(auth, name):
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        user = auth.register(
            username=name, email=f"{name}@example.com", password="TestPass123!"
        )
        return user, auth.login(name, "TestPass123!")


_JUNK_CONFIGS = [
    {"sessions": None},
    {"sessions": "junk"},
    {"sessions": ["absolute_timeout_hours"]},
    {"sessions": 12345},
    {"sessions": True},
    "junk",
    None,
    ["sessions"],
    12345,
]


@pytest.mark.parametrize("junk", _JUNK_CONFIGS)
def test_rotate_live_session_with_non_dict_config_blocks(db, auth_manager, junk):
    user, login = _register_and_login(auth_manager, "rotate_non_dict_cfg")
    manager = auth_manager._get_manager()
    original = manager._config
    manager._config = junk
    try:
        rotated = manager.rotate_session_id(user.id, login.session.id)
    finally:
        manager._config = original

    assert rotated.id != login.session.id
    assert rotated.user_id == user.id


def test_rotate_still_applies_legitimate_absolute_cap(db, auth_manager):
    """Control: a well-formed sessions block is still honoured after the guard."""
    user, login = _register_and_login(auth_manager, "rotate_real_cap")
    manager = auth_manager._get_manager()
    original = manager._config
    sessions = dict(original.get("sessions") or {})
    sessions["absolute_timeout_hours"] = 720
    manager._config = {**original, "sessions": sessions}
    try:
        db.execute(
            "UPDATE auth_sessions SET created_at = ? WHERE id = ?",
            (int(time.time() * 1000) - (721 * _HOUR_MS), login.session.id),
        )
        with pytest.raises(TokenExpiredError):
            manager.rotate_session_id(user.id, login.session.id)
    finally:
        manager._config = original
