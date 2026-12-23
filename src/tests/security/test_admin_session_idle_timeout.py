"""Admin sessions must expire after the documented idle timeout.

``admin_ui.security.session.timeout_idle_minutes`` (default 30) is declared in
``config_defaults`` and documented as the admin session idle timeout, but
``admin_sessions`` had no activity column and ``SessionMixin.validate_session``
only checked the absolute ``expires_at``. An unused (or stolen and parked)
admin bearer therefore stayed valid for the whole absolute lifetime (8 hours by
default) no matter how long it sat idle.

These tests pin the idle deadline (including its sliding refresh on use), the
absolute cap that activity may never extend, and the hashed-at-rest storage.
"""

import time
import uuid

import pytest

import utils.config as config
from src.core.admin.auth import create_session, validate_session
from src.core.admin.auth.helpers import _hash_admin_token

pytestmark = [pytest.mark.security, pytest.mark.unit]

_ADMIN_ID = 918273646


def _make_admin(db) -> int:
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            _ADMIN_ID,
            "idle_probe",
            "!",
            "idle_probe@example.com",
            int(time.time()),
        ),
    )
    return _ADMIN_ID


def _insert_session(
    db, token: str, *, created_at: int, expires_at: int, last_seen_at=None
) -> None:
    db.execute(
        "INSERT INTO admin_sessions "
        "(id, admin_id, token, created_at, expires_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            int(uuid.uuid4().hex[:15], 16) or 1,
            _ADMIN_ID,
            _hash_admin_token(token),
            created_at,
            expires_at,
            last_seen_at,
        ),
    )


def _patch_admin_ui(monkeypatch, section) -> None:
    original_get = config.get

    def fake_get(key, default=None):
        if key == "admin_ui":
            return section
        return original_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)


# ---------------------------------------------------------------------------
# Idle deadline
# ---------------------------------------------------------------------------


def test_stale_idle_session_is_rejected_while_absolute_ttl_remains(db, monkeypatch):
    """A session untouched for longer than the idle timeout must not validate."""
    _make_admin(db)
    _patch_admin_ui(monkeypatch, {})
    now = int(time.time())
    _insert_session(
        db,
        "idle-too-old",
        created_at=now - 31 * 60,
        expires_at=now + 8 * 3600,
    )

    assert validate_session(db, "idle-too-old") is None


def test_activity_slides_the_idle_deadline(db, monkeypatch):
    _make_admin(db)
    _patch_admin_ui(monkeypatch, {})
    token = create_session(db, _ADMIN_ID)
    now = int(time.time())
    db.execute(
        "UPDATE admin_sessions SET last_seen_at = ? WHERE admin_id = ?",
        (now - 20 * 60, _ADMIN_ID),
    )

    assert validate_session(db, token) == _ADMIN_ID
    refreshed = db.fetch_one(
        "SELECT last_seen_at FROM admin_sessions WHERE admin_id = ?", (_ADMIN_ID,)
    )["last_seen_at"]
    assert int(refreshed) >= now

    # The refresh moved the deadline: a session idle past it is refused again.
    db.execute(
        "UPDATE admin_sessions SET last_seen_at = ? WHERE admin_id = ?",
        (int(time.time()) - 31 * 60, _ADMIN_ID),
    )
    assert validate_session(db, token) is None


def test_idle_timeout_honours_configuration(db, monkeypatch):
    _make_admin(db)
    _patch_admin_ui(monkeypatch, {"security": {"session": {"timeout_idle_minutes": 5}}})
    now = int(time.time())
    _insert_session(db, "idle-6m", created_at=now - 6 * 60, expires_at=now + 3600)

    assert validate_session(db, "idle-6m") is None


@pytest.mark.parametrize(
    "raw", [None, 0, -1, True, 1.5, "not-a-minute", [], {}, float("inf")]
)
def test_malformed_idle_timeout_falls_back_to_default(db, monkeypatch, raw):
    _make_admin(db)
    _patch_admin_ui(
        monkeypatch, {"security": {"session": {"timeout_idle_minutes": raw}}}
    )
    now = int(time.time())
    _insert_session(db, "idle-default", created_at=now - 29 * 60, expires_at=now + 3600)

    assert validate_session(db, "idle-default") == _ADMIN_ID


# ---------------------------------------------------------------------------
# Absolute cap and storage
# ---------------------------------------------------------------------------


def test_activity_never_extends_the_absolute_expiry(db, monkeypatch):
    _make_admin(db)
    _patch_admin_ui(monkeypatch, {})
    now = int(time.time())
    _insert_session(
        db,
        "absolute-expired",
        created_at=now - 60,
        expires_at=now - 1,
        last_seen_at=now,
    )

    assert validate_session(db, "absolute-expired") is None


def test_minted_session_stores_only_the_hash_and_starts_active(db, monkeypatch):
    _make_admin(db)
    _patch_admin_ui(monkeypatch, {})
    token = create_session(db, _ADMIN_ID)

    row = db.fetch_one(
        "SELECT token, last_seen_at, created_at FROM admin_sessions WHERE admin_id = ?",
        (_ADMIN_ID,),
    )
    assert row["token"] == _hash_admin_token(token)
    assert row["token"] != token
    assert int(row["last_seen_at"]) >= int(row["created_at"])
