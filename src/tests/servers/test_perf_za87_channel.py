"""Bounded work: an unchanged channel settings PATCH must not rewrite or evict.

``ChannelHandler.update_channel`` built its UPDATE from *supplied* fields, not
from fields that actually differed from the stored row. A client re-submitting
a settings form with the same values therefore rewrote ``srv_channels``, bumped
``updated_at``, emitted an audit row and unconditionally invalidated every
``server_channels:*`` cache, so the next channel-list read rebuilt the whole
read model. The work below pins that path to a pure read.
"""

import pytest

from src.core.servers.handlers import channel_handler as channel_handler_mod
from src.tests._conftest.sql_guard import capture_executed_sql, update_statements

pytestmark = pytest.mark.unit


def test_unchanged_channel_settings_skip_write_and_cache_invalidation(
    server_with_channels, monkeypatch
):
    (server, owner, _admin, _member, _outsider, general, *_rest, servers) = (
        server_with_channels
    )
    invalidations = []
    monkeypatch.setattr(
        channel_handler_mod,
        "invalidate_pattern",
        lambda pattern: invalidations.append(pattern),
    )

    captured = capture_executed_sql(
        servers._db,
        lambda: servers.update_channel(
            owner.id,
            general.id,
            name=general.name,
            topic=general.topic or "",
            nsfw=bool(general.nsfw),
            slowmode_seconds=general.slowmode_seconds,
            read_receipts_enabled=bool(general.read_receipts_enabled),
            category_id=general.category_id or 0,
        ),
    )

    updates = update_statements(captured)
    assert updates == [], (
        f"unchanged channel PATCH issued {len(updates)} UPDATE(s): {updates}"
    )
    assert invalidations == [], (
        f"unchanged channel PATCH invalidated the channel-list cache "
        f"{len(invalidations)} time(s): {invalidations}"
    )


def test_changed_channel_setting_still_writes_and_invalidates(
    server_with_channels, monkeypatch
):
    (server, owner, _admin, _member, _outsider, general, *_rest, servers) = (
        server_with_channels
    )
    invalidations = []
    monkeypatch.setattr(
        channel_handler_mod,
        "invalidate_pattern",
        lambda pattern: invalidations.append(pattern),
    )

    captured = capture_executed_sql(
        servers._db,
        lambda: servers.update_channel(
            owner.id, general.id, name="renamed-channel"
        ),
    )

    assert len(update_statements(captured)) == 1, "a real change must still persist"
    assert invalidations, "a real change must still evict cached channel lists"
