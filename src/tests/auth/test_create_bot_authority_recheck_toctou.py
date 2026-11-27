"""Stale-authority regression for bot creation (credential minting).

``BotMixin.create_bot`` reads the owner's ``auth_users.permissions`` row and
derives the ``bots.create`` verdict (plus the delegation ceiling) at method
entry, then performs several reads/validations and only afterwards opens its
write transaction and INSERTs the bot principal plus its long-lived token.
No authority verdict is re-derived under the held transaction, so a permission
revocation landing in the check->write gap still mints a bot credential with
authority the owner no longer has. These tests inject that revocation and
assert the write no longer happens; the trailing "unchanged" test guards
against over-hardening.
"""

import uuid
from unittest.mock import patch

import pytest

import src.core.auth.managers.bot as bot_mod
from src.core.auth.exceptions import PermissionDeniedError
from src.core.auth.permissions import permissions_to_json

pytestmark = pytest.mark.unit

_GRANTED = {
    "bots.create": True,
    "bots.manage": True,
    "messages.send": True,
}
_REVOKED = dict(_GRANTED, **{"bots.create": False})


def _make_owner(db, auth_manager, tag, perms):
    from src.utils import encryption

    name = f"botauth_{tag}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        owner = auth_manager.register(name, f"{name}@example.com", "TestPass123!")
    db.execute(
        "UPDATE auth_users SET permissions = ? WHERE id = ?",
        (permissions_to_json(perms), owner.id),
    )
    return owner


def _revoke_in_gap(monkeypatch, db, owner, remaining):
    """Revoke ``bots.create`` after the first (early) verdict."""
    real_has = bot_mod.has_permission
    calls = {"n": 0}

    def racing_has(perms, permission, *args, **kwargs):
        if permission == "bots.create":
            calls["n"] += 1
            result = real_has(perms, permission, *args, **kwargs)
            if calls["n"] == 1:
                db.execute(
                    "UPDATE auth_users SET permissions = ? WHERE id = ?",
                    (permissions_to_json(remaining), owner.id),
                )
            return result
        return real_has(perms, permission, *args, **kwargs)

    monkeypatch.setattr(bot_mod, "has_permission", racing_has)
    return calls


def test_create_bot_denied_when_authority_revoked_in_gap(
    db, auth_manager, monkeypatch
):
    owner = _make_owner(db, auth_manager, "gap", _GRANTED)
    username = f"gapbot_{uuid.uuid4().hex[:8]}"

    calls = _revoke_in_gap(monkeypatch, db, owner, _REVOKED)
    with pytest.raises(PermissionDeniedError):
        auth_manager.create_bot(
            owner_id=owner.id,
            username=username,
            display_name="Gap Bot",
            permissions={"messages.send": True},
        )
    # Non-vacuous: the fix must re-run the gate while the write txn is held.
    assert calls["n"] >= 2, "bots.create was never re-checked before the write"

    row = db.fetch_one(
        "SELECT 1 FROM auth_bots WHERE owner_id = ? AND username = ?",
        (owner.id, username),
    )
    assert row is None, "a bot credential was minted with revoked authority"


def test_create_bot_allowed_when_authority_unchanged(db, auth_manager):
    owner = _make_owner(db, auth_manager, "steady", _GRANTED)
    username = f"steadybot_{uuid.uuid4().hex[:8]}"
    bot = auth_manager.create_bot(
        owner_id=owner.id,
        username=username,
        display_name="Steady Bot",
        permissions={"messages.send": True},
    )
    assert bot is not None
    assert bot.owner_id == owner.id
