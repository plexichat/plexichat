"""The core admin audit sink binds the actor to the authenticated request."""

from types import SimpleNamespace

from src.api.middleware.request_context import (
    bind_current_context,
    reset_current_context,
    set_request_user,
)
from src.core.admin.logging import AdminLogEntry, AdminLogger


class _CaptureDB:
    def __init__(self):
        self.params = []

    def column_exists(self, table, column):
        return True

    def execute(self, sql, params):
        self.params.append(params)


class _Request:
    def __init__(self):
        self.scope = {"state": {}}


def _written_actor(db, admin_id):
    logger = AdminLogger(file_logger=None)
    logger.log_action(
        db,
        AdminLogEntry(
            admin_id=admin_id,
            action="user.ban",
            target_type="user",
            target_id=5,
        ),
        log_to_file=False,
    )
    return db.params[0][0]


def test_sink_overrides_forged_actor_with_authenticated_request_user():
    request = _Request()
    token = bind_current_context(request)
    try:
        set_request_user(request, SimpleNamespace(user_id=777))
        db = _CaptureDB()
        assert _written_actor(db, 999) == 777
    finally:
        reset_current_context(token)


def test_sink_keeps_caller_actor_without_request_context():
    db = _CaptureDB()
    assert _written_actor(db, 42) == 42


def test_sink_ignores_unusable_request_user():
    request = _Request()
    token = bind_current_context(request)
    try:
        set_request_user(request, SimpleNamespace(user_id="not-an-id"))
        db = _CaptureDB()
        assert _written_actor(db, 17) == 17
    finally:
        reset_current_context(token)
