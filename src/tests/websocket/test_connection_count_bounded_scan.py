"""Bounded read of the shared cross-worker connection registry on the count path.

``get_user_connection_count`` feeds ``can_user_connect`` (a request-path
admission decision) and gateway offline detection. It used to call SMEMBERS on
``gateway:connections:<uid>`` and materialise that whole shared SET into a
Python set on every worker, so one large key could allocate unbounded memory
per request. The read is now capped paged SSCAN; a truncated or failing scan
fails closed instead of undercounting.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module

pytestmark = pytest.mark.unit


class PagedValkey:
    """In-process SET double that only exposes paged SSCAN for the registry."""

    def __init__(self, members, *, error=False):
        self.worker_id = "node-B"
        self.members = set(str(m) for m in members)
        self.hashes = {}
        self.error = error
        self.scan_calls = 0
        self.smembers_calls = 0
        self.max_batch = 0
        self.seen = 0

    def sscan(self, key, cursor=0, count=None, match=None):
        self.scan_calls += 1
        if self.error:
            raise OSError("broker unavailable")
        ordered = sorted(self.members)
        start = int(cursor)
        batch = ordered[start : start + count]
        self.max_batch = max(self.max_batch, len(batch))
        self.seen += len(batch)
        next_cursor = start + len(batch)
        if next_cursor >= len(ordered):
            next_cursor = 0
        return str(next_cursor), batch

    def smembers(self, key):
        self.smembers_calls += 1
        return set(self.members)

    def srem(self, key, *values):
        for value in values:
            self.members.discard(str(value))
        return len(values)

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))


class LegacyValkey:
    """Client with no SSCAN surface: legacy SMEMBERS behaviour is preserved."""

    def __init__(self, members):
        self.worker_id = "node-B"
        self.members = set(str(m) for m in members)
        self.hashes = {}
        self.smembers_calls = 0

    def smembers(self, key):
        self.smembers_calls += 1
        return set(self.members)

    def srem(self, key, *values):
        for value in values:
            self.members.discard(str(value))
        return len(values)

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))


def _manager(monkeypatch, fake, now=10_000):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: now)
    return session_module.SessionManager()


def _live_lease(member, now=10_000):
    worker, _, conn = member.partition(":")
    return session_module.connection_info_key(conn), {
        "worker": worker,
        "expires_at": str(now + 60_000),
    }


def test_count_reads_shared_registry_in_bounded_pages(monkeypatch):
    members = ["node-A:c%d" % i for i in range(3)]
    fake = PagedValkey(members)
    for member in members:
        key, fields = _live_lease(member)
        fake.hashes[key] = fields
    sm = _manager(monkeypatch, fake)

    assert sm.get_user_connection_count(42) == 3
    assert sm.can_user_connect(42) is True
    # No whole-set materialisation: only bounded SSCAN pages were used.
    assert fake.smembers_calls == 0
    assert fake.scan_calls <= session_module._CONNECTION_REGISTRY_SCAN_PAGES
    assert fake.max_batch <= session_module._CONNECTION_REGISTRY_SCAN_PAGE
    assert fake.seen <= session_module._CONNECTION_REGISTRY_SCAN_CAP


def test_huge_shared_key_cannot_be_materialised_or_over_admit(monkeypatch):
    huge = [
        "node-A:g%d" % i
        for i in range(session_module._CONNECTION_REGISTRY_SCAN_CAP * 4)
    ]
    fake = PagedValkey(huge)
    sm = _manager(monkeypatch, fake)

    # Truncated view cannot prove the user is under the cap: fail closed.
    assert sm.can_user_connect(42) is False
    assert fake.smembers_calls == 0
    assert fake.scan_calls <= session_module._CONNECTION_REGISTRY_SCAN_PAGES
    assert fake.max_batch <= session_module._CONNECTION_REGISTRY_SCAN_PAGE
    assert fake.seen <= session_module._CONNECTION_REGISTRY_SCAN_CAP


def test_scan_error_fails_closed(monkeypatch):
    fake = PagedValkey(["node-A:c0"], error=True)
    sm = _manager(monkeypatch, fake)

    assert sm.can_user_connect(42) is False
    assert fake.smembers_calls == 0
    assert fake.scan_calls >= 1


def test_client_without_sscan_keeps_legacy_read(monkeypatch):
    fake = LegacyValkey(["node-A:c0"])
    key, fields = _live_lease("node-A:c0")
    fake.hashes[key] = fields
    sm = _manager(monkeypatch, fake)

    assert sm.get_user_connection_count(7) == 1
    assert fake.smembers_calls == 1
