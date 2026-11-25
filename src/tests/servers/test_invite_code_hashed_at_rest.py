"""Invite codes are stored as one-way digests, never as bearer plaintext."""

from __future__ import annotations

import hashlib

import pytest

from src.core.servers.schema import hash_legacy_invite_codes

pytestmark = [pytest.mark.servers, pytest.mark.security]


def _digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def test_invite_code_never_appears_in_database(server_with_channels, db):
    """Non-vacuity: a freshly minted bearer code is not persisted verbatim."""
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels
    invite = servers.create_invite(owner.id, general.id)

    row = db.fetch_one("SELECT code FROM srv_invites WHERE id = ?", (invite.id,))
    assert row is not None
    stored = row["code"]
    assert stored == _digest(invite.code)
    assert invite.code not in stored

    every_code = "\n".join(
        str(r["code"]) for r in db.fetch_all("SELECT code FROM srv_invites")
    )
    assert invite.code not in every_code

    # A holder of the raw code still resolves and redeems the invite.
    resolved = servers.get_invite(invite.code)
    assert resolved is not None and resolved.code == invite.code
    member = servers.use_invite(outsider.id, invite.code)
    assert member.server_id == server.id


def test_legacy_plaintext_invite_codes_are_hashed_in_place(server_with_channels, db):
    """The migration converts pre-existing plaintext rows; links keep working."""
    _, owner, _, _, _, general, _, _, _, servers = server_with_channels
    invite = servers.create_invite(owner.id, general.id)

    # Simulate a pre-migration row written by the old, plaintext-building code.
    db.execute("UPDATE srv_invites SET code = ? WHERE id = ?", (invite.code, invite.id))
    before = db.fetch_one("SELECT code FROM srv_invites WHERE id = ?", (invite.id,))
    assert before is not None and before["code"] == invite.code

    hash_legacy_invite_codes(db)

    after = db.fetch_one("SELECT code FROM srv_invites WHERE id = ?", (invite.id,))
    assert after is not None and after["code"] == _digest(invite.code)
    assert servers.get_invite(invite.code) is not None

    # Idempotent: a second pass leaves already-hashed rows untouched.
    hash_legacy_invite_codes(db)
    again = db.fetch_one("SELECT code FROM srv_invites WHERE id = ?", (invite.id,))
    assert again is not None and again["code"] == _digest(invite.code)
