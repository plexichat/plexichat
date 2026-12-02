"""Identical webhook config saves must not rewrite the row (bounded work)."""

import uuid

import pytest

from src.core.webhooks import PermissionDeniedError

pytestmark = pytest.mark.unit


class _CountingDB:
    """Forward to the real DB while recording webhook UPDATE statements."""

    def __init__(self, db):
        self._real = db
        self.updates = []

    def execute(self, sql, params=()):
        if str(sql).lstrip().upper().startswith("UPDATE WEBHOOK_WEBHOOKS"):
            self.updates.append((str(sql), tuple(params)))
        return self._real.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _grant_manage(base_server_setup):
    setup = base_server_setup
    servers = setup["servers"]
    owner = setup["owner"]
    member = setup["member"]
    server = setup["server"]
    role = servers.create_role(
        owner.id,
        server.id,
        f"webhook-noop-admin-{uuid.uuid4().hex[:6]}",
        permissions={"webhooks.manage": True},
    )
    servers.assign_role(owner.id, server.id, member.id, role.id)
    assert servers.get_permissions(member.id, server.id).get("webhooks.manage") is True
    return setup, role


def _make_webhook(setup):
    return setup["webhooks"].create_webhook(
        user_id=setup["member"].id,
        channel_id=setup["channel"].id,
        name=f"noop-{uuid.uuid4().hex[:6]}",
    )


def test_identical_webhook_config_resave_skips_all_writes(base_server_setup):
    """A bounded run of identical config saves must emit zero UPDATEs."""
    setup, _role = _grant_manage(base_server_setup)
    mgr = setup["webhooks"]
    wh = _make_webhook(setup)

    original = mgr._db
    counting = _CountingDB(original)
    mgr._db = counting
    try:
        for _ in range(6):
            updated = mgr.update_webhook(
                user_id=setup["member"].id,
                webhook_id=wh.id,
                name=wh.name,
                avatar_url=wh.avatar_url,
                channel_id=wh.channel_id,
                require_signed_deliveries=bool(wh.require_signed_deliveries),
            )
    finally:
        mgr._db = original

    assert updated.updated_at == wh.updated_at, "no-op save bumped updated_at"
    assert counting.updates == [], (
        f"6 identical saves emitted {len(counting.updates)} UPDATEs: {counting.updates}"
    )


def test_genuine_webhook_config_change_still_writes(base_server_setup):
    """Non-vacuity: a real change still persists exactly once."""
    setup, _role = _grant_manage(base_server_setup)
    mgr = setup["webhooks"]
    wh = _make_webhook(setup)

    original = mgr._db
    # updated_at has millisecond resolution: pin the row to an older value so
    # a genuine write must move it, without depending on two calls landing in
    # different milliseconds.
    original.execute(
        "UPDATE webhook_webhooks SET updated_at = ? WHERE id = ?", (0, wh.id)
    )
    before = original.fetch_one(
        "SELECT updated_at FROM webhook_webhooks WHERE id = ?", (wh.id,)
    )
    assert before is not None

    counting = _CountingDB(original)
    mgr._db = counting
    try:
        updated = mgr.update_webhook(
            user_id=setup["member"].id,
            webhook_id=wh.id,
            name=f"renamed-{uuid.uuid4().hex[:6]}",
            require_signed_deliveries=True,
        )
    finally:
        mgr._db = original

    assert len(counting.updates) == 1, counting.updates
    assert updated.name != wh.name
    assert updated.require_signed_deliveries is True
    assert updated.updated_at > before["updated_at"]


def test_identical_resave_still_rechecks_authority(base_server_setup):
    """The no-op path must not skip the authoritative permission re-check."""
    setup, _role = _grant_manage(base_server_setup)
    mgr = setup["webhooks"]
    wh = _make_webhook(setup)

    real_check = mgr._check_manage_webhooks_permission
    calls = {"n": 0}

    def revoked_in_gap(user_id, server_id, channel_id=None):
        calls["n"] += 1
        return calls["n"] == 1

    mgr._check_manage_webhooks_permission = revoked_in_gap
    try:
        with pytest.raises(PermissionDeniedError) as exc:
            mgr.update_webhook(
                user_id=setup["member"].id,
                webhook_id=wh.id,
                name=wh.name,
            )
        assert exc.value.permission == "webhooks.manage"
        assert calls["n"] >= 2, "no-op save skipped the authoritative re-check"
    finally:
        mgr._check_manage_webhooks_permission = real_check
