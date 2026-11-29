"""Invite-code minting no longer probes the DB once per generated code.

``generate_invite_code`` used to issue ``SELECT 1 FROM srv_invites WHERE code = ?``
for every mint, even though the code is a 128-bit ``secrets.token_urlsafe`` draw
and ``srv_invites.code`` is UNIQUE at INSERT time. The probe cost a DB round
trip per invite without adding safety. Recently minted codes are now tracked in
a bounded in-process set; a repeat draw is redrawn from memory, and the table's
UNIQUE constraint remains the authoritative cross-worker guard.

Assertions are on call counts and scalar results only -- no timing benchmark.
"""

from __future__ import annotations

import pytest

from src.core.plexijoin.validation import validate_join_code
from src.core.servers.handlers.members import invites as invites_mod
from src.core.servers.handlers.members.invites import MemberInviteMixin

pytestmark = [pytest.mark.unit]


class _CountingDB:
    """Records every fetch_one; the mint path must not issue any."""

    def __init__(self):
        self.fetch_calls = []

    def fetch_one(self, sql, params=()):
        self.fetch_calls.append((sql, tuple(params)))
        return None


class _Manager:
    def __init__(self, length=8):
        self._config = {"invite_code_length": length}


@pytest.fixture
def invite_handler():
    """Isolated invite handler with a restored module-global code cache.

    ``invites_mod._RECENT_INVITE_CODES`` is process-wide. The old helper
    cleared it at setup but left it mutated at teardown, so the cache state
    of the last test leaked into later suites in the same process. Snapshot
    it and restore in ``finally``: each test starts clean without polluting
    the module for whatever runs next.
    """
    original_codes = set(invites_mod._RECENT_INVITE_CODES)
    invites_mod._RECENT_INVITE_CODES.clear()
    try:
        handler = MemberInviteMixin()
        handler.manager = _Manager()
        handler.db = _CountingDB()
        yield handler
    finally:
        invites_mod._RECENT_INVITE_CODES.clear()
        invites_mod._RECENT_INVITE_CODES.update(original_codes)


def test_mint_issues_no_db_uniqueness_probe(invite_handler):
    codes = [invite_handler.generate_invite_code() for _ in range(128)]
    assert invite_handler.db.fetch_calls == [], "mint must not hit the DB per code"
    assert len(set(codes)) == 128, "codes must remain unique"
    assert all(len(c) == 22 for c in codes), "token_urlsafe(16) is 22 chars"
    assert all(validate_join_code(c) == c for c in codes), "codes still validate"


def test_repeat_draw_is_redrawn_from_cache_without_db(invite_handler):
    real = invites_mod.secrets.token_urlsafe
    calls = {"n": 0}

    def fake(nbytes):
        calls["n"] += 1
        return "REPEATED" if calls["n"] < 3 else "FRESHCODE"

    try:
        invites_mod.secrets.token_urlsafe = fake
        first = invite_handler.generate_invite_code()
        second = invite_handler.generate_invite_code()
    finally:
        invites_mod.secrets.token_urlsafe = real
    assert first == "REPEATED"
    assert second == "FRESHCODE", "cached repeat must be redrawn in memory"
    assert calls["n"] == 3, "one extra CSPRNG draw, no DB fallback"
    assert invite_handler.db.fetch_calls == []


def test_minted_code_cache_is_bounded(invite_handler):
    for _ in range(invites_mod._RECENT_INVITE_CODE_CAP + 64):
        invite_handler.generate_invite_code()
    assert len(invites_mod._RECENT_INVITE_CODES) <= invites_mod._RECENT_INVITE_CODE_CAP
