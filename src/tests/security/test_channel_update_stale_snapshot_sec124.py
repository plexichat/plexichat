"""Channel settings writes must retire per-viewer cached snapshots.

``ChannelHandler.update_channel`` changes authorization-relevant channel
fields -- most notably the ``nsfw`` visibility flag, plus name, topic and
category. The core write used to invalidate only the manager's narrow
``srv_channel:*`` / ``server_channels:*`` tiers. The per-viewer HTTP snapshots
``channel_api:*`` (single-channel body, 5s TTL) and ``server_channels_api:*``
(permission-filtered channel list, 30s TTL) embed those fields and are filled
behind a membership / channels.view gate; neither the core write nor the PATCH
route evicted them. A channel flipped to nsfw (or renamed or moved) therefore
kept serving its pre-change body to every warm viewer until TTL expiry.

The regression pins fail-closed eviction at the core write boundary: the
namespaces are dropped whenever the write commits, and a later cache miss
recomputes from the authoritative tables instead of replaying a stale grant.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.handlers.channel_handler import ChannelHandler

pytestmark = [pytest.mark.security, pytest.mark.unit]

SERVER_ID = 771_001
CHANNEL_ID = 771_002
USER_ID = 771_003


class _Db:
    def execute(self, *a, **k):
        return None

    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass


class _Manager:
    _channel_cache_prefix = "srv_channel:"

    def __init__(self):
        self.invalidations = []

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(
            id=channel_id,
            server_id=SERVER_ID,
            channel_type="text",
            name="general",
            topic=None,
            nsfw=False,
            slowmode_seconds=0,
            read_receipts_enabled=True,
            category_id=None,
        )

    def require_permission(self, *a, **k):
        return None

    def _cache_invalidate(self, prefix, key=None):
        self.invalidations.append((prefix, key))

    def _get_timestamp(self):
        return 1

    def _log_audit(self, *a, **k):
        return None


@pytest.fixture
def recorded(monkeypatch):
    import src.core.servers.handlers.channel_handler as handler_mod

    patterns = []
    monkeypatch.setattr(
        handler_mod, "invalidate_pattern", lambda p: patterns.append(p) or 0
    )
    handler = object.__new__(ChannelHandler)
    handler.manager = _Manager()
    handler.db = _Db()
    handler.validate_channel_name = lambda name, ctype: name
    return handler, patterns


def test_channel_update_evicts_per_viewer_snapshots(recorded):
    handler, patterns = recorded
    handler.update_channel(USER_ID, CHANNEL_ID, name="renamed", nsfw=True)

    dropped = set(patterns)
    # Non-vacuity: the pre-existing narrow tiers are still invalidated.
    assert f"server_channels:*{SERVER_ID}*" in dropped
    assert handler.manager.invalidations, "narrow channel cache not invalidated"
    # The gap: per-viewer snapshots that embed name/nsfw must be dropped too.
    assert "channel_api:*" in dropped, "stale per-channel GET survived the write"
    assert "server_channels_api:*" in dropped, "stale per-viewer list survived"


def test_channel_update_evicts_snapshots_on_visibility_flip_only(recorded):
    handler, patterns = recorded
    handler.update_channel(USER_ID, CHANNEL_ID, nsfw=True)

    dropped = set(patterns)
    assert "channel_api:*" in dropped, "nsfw flip left a stale channel body"
    assert "server_channels_api:*" in dropped, "nsfw flip left a stale channel list"
