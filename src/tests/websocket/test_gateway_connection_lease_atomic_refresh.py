"""Lease refresh must check the owner token and extend atomically.

Regression for the remaining non-atomic owner guard on the gateway
HEARTBEAT path: refresh used to HGET ``conn:<id>:info.worker``, then
HSET ``expires_at`` and EXPIRE as separate round trips. A cross-worker
RESUME landing between the check and the write handed the socket to a
peer, and the stale worker then extended the successor's lease deadline
and hash TTL. The check-and-extend now runs in one Lua script
(``_REFRESH_CONNECTION_LEASE_LUA``), mirroring the unregister teardown.

The stub's ``eval_lua`` faithfully models that script's semantics
statically available here: owner-token comparison, extend-only deadline
against the CURRENT stored stamp, then HSET+EXPIRE. The race is injected
through ``hget``: the due-check read returns our stamp, but the store
flips to the peer immediately afterwards -- exactly the window the old
sequence wrote through. Assertions are scalar/attribute only.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module

pytestmark = pytest.mark.unit


class AtomicRefreshValkey:
    """Valkey double with a faithful model of the refresh Lua script."""

    def __init__(
        self,
        flip_worker_after_due_read: bool = False,
        bump_stamp_after_due_read: int | None = None,
    ):
        self.worker_id = "node-B"
        self.hashes = {}
        self.expire_calls = []
        self.hset_calls = []
        self.eval_calls = []
        self.flip_worker_after_due_read = flip_worker_after_due_read
        self.bump_stamp_after_due_read = bump_stamp_after_due_read

    def hget(self, key, field):
        value = self.hashes.get(key, {}).get(field)
        if field == "expires_at" and key in self.hashes:
            if self.flip_worker_after_due_read:
                # A peer RESUME claims the connection right after our
                # due-check read, before any owner check/write could run.
                self.hashes[key]["worker"] = "node-C"
                self.flip_worker_after_due_read = False
            if self.bump_stamp_after_due_read is not None:
                # A sibling refresh of THIS worker's lease lands after our
                # due-check read (worker unchanged, stamp advanced).
                self.hashes[key]["expires_at"] = str(self.bump_stamp_after_due_read)
                self.bump_stamp_after_due_read = None
        return value

    def hset(self, key, field, value):
        self.hset_calls.append((key, field, str(value)))
        self.hashes.setdefault(key, {})[field] = str(value)
        return 1

    def expire(self, key, ttl):
        self.expire_calls.append((key, ttl))
        return 1

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls.append((script, list(keys or []), list(args or [])))
        key = keys[0]
        owner_arg, deadline_arg, ttl_arg, ceiling_arg = args
        stored = self.hashes.get(key, {})
        if not stored.get("worker") or stored.get("worker") != str(owner_arg):
            return 0
        deadline = str(deadline_arg)
        existing = stored.get("expires_at")
        try:
            # Extend-only inside the plausibility horizon, exactly like the
            # production script: an out-of-range stamp is not preserved.
            if (
                existing is not None
                and int(existing) > int(deadline)
                and int(existing) <= int(ceiling_arg)
            ):
                deadline = str(existing)
        except (TypeError, ValueError):
            pass
        stored["expires_at"] = deadline
        self.expire_calls.append((key, int(ttl_arg)))
        return 1


def _manager(monkeypatch, fake):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    sm = session_module.SessionManager()
    assert sm.worker_id == "node-B"
    return sm


KEY = session_module.connection_info_key("conn-atomic")


def test_peer_resume_between_due_read_and_write_is_not_extended(monkeypatch):
    fake = AtomicRefreshValkey(flip_worker_after_due_read=True)
    sm = _manager(monkeypatch, fake)
    t0 = 100_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0)}

    sm._valkey_refresh_connection_lease(5, "conn-atomic")

    # The peer owns the lease now: our stale heartbeat must not rewrite
    # its deadline or re-arm the TTL, via either the script or HSET.
    assert len(fake.eval_calls) == 1
    assert fake.eval_calls[0][0] == session_module._REFRESH_CONNECTION_LEASE_LUA
    assert fake.hashes[KEY]["worker"] == "node-C"
    assert int(fake.hashes[KEY]["expires_at"]) == t0
    assert fake.hset_calls == []
    assert fake.expire_calls == []


def test_owner_refresh_extends_own_lease_and_rearms_ttl(monkeypatch):
    fake = AtomicRefreshValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 200_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0)}

    sm._valkey_refresh_connection_lease(5, "conn-atomic")

    assert len(fake.eval_calls) == 1
    assert fake.eval_calls[0][1] == [KEY]
    assert fake.eval_calls[0][2][0] == "node-B"
    assert int(fake.hashes[KEY]["expires_at"]) == (
        t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    )
    assert fake.expire_calls == [(KEY, 3600)]
    assert fake.hset_calls == []


def test_refresh_never_shortens_stored_high_water_stamp(monkeypatch):
    t0 = 300_000
    ttl_ms = session_module.CONNECTION_LEASE_TTL_S * 1000
    # A sibling refresh advances the stamp past our candidate after our
    # due-check read returned the old, due stamp.
    high_water = t0 + ttl_ms + 60_000
    fake = AtomicRefreshValkey(bump_stamp_after_due_read=high_water)
    sm = _manager(monkeypatch, fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0)}

    sm._valkey_refresh_connection_lease(5, "conn-atomic")

    # Extend-only: the script keeps the stored stamp rather than our
    # shorter candidate, but still re-arms the hash TTL for our own lease.
    assert int(fake.hashes[KEY]["expires_at"]) == high_water
    assert fake.expire_calls == [(KEY, 3600)]


def test_missing_owner_fails_closed_on_script_path(monkeypatch):
    fake = AtomicRefreshValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 400_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"expires_at": str(t0)}

    sm._valkey_refresh_connection_lease(5, "conn-atomic")

    assert int(fake.hashes[KEY]["expires_at"]) == t0
    assert fake.hset_calls == []
    assert fake.expire_calls == []


def test_refresh_replaces_out_of_range_stored_stamp(monkeypatch):
    """A corrupt far-future stamp must be healed, not preserved forever.

    The script is extend-only, so an unbounded peer-written high-water would
    survive every heartbeat; the due-check would also never consider it due
    and the info hash TTL would stop being re-armed.
    """
    fake = AtomicRefreshValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 500_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0 + 10**15)}

    sm._valkey_refresh_connection_lease(5, "conn-atomic")

    assert int(fake.hashes[KEY]["expires_at"]) == (
        t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    )
    assert fake.expire_calls == [(KEY, 3600)]
