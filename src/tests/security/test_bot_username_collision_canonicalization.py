"""Bot username collision probes must follow the account canonicalization rule.

``BotMixin.create_bot`` checked collisions with a case-sensitive
``username = ?`` predicate against both ``auth_users`` and ``auth_bots``,
while the principal's canonical identity is case-insensitive: registration
uses ``LOWER(username) = LOWER(?)``, the schema carries the
``idx_auth_users_username_lower`` unique index, and the login paths fold
leading/trailing whitespace into the principal. A differently cased or
whitespace-padded spelling of a live name therefore bypassed the clean
``UserExistsError`` and reached the INSERTs, where it either hit the
case-insensitive unique index (unhandled IntegrityError -> 500, an
account-existence oracle against the 409 an exact spelling gets) or minted
a second addressable spelling of the same principal.

Non-vacuous: the exact-casing control proves the collision guard is reached;
both variant cases and the canonical-storage case fail on the unpatched tree.
"""

import uuid

import pytest

from src.core.auth.exceptions import UserExistsError

pytestmark = pytest.mark.security


def _bot_name(tag):
    return f"botnorm_{tag}_{uuid.uuid4().hex[:8]}"


def test_case_variant_of_existing_bot_is_rejected_cleanly(db, auth_manager, test_user):
    base = _bot_name("case")
    created = auth_manager.create_bot(test_user.id, base, "Original Bot")
    assert created.username == base  # non-vacuous: first bot really exists

    # Exact spelling takes the collision guard and yields the clean 409-class
    # error on both the patched and unpatched tree.
    with pytest.raises(UserExistsError):
        auth_manager.create_bot(test_user.id, base, "Duplicate Bot")

    # A differently cased spelling names the SAME principal under the
    # registration case rule. It must take that same guard, not slip past a
    # case-sensitive probe into the (case-insensitively unique) INSERT.
    with pytest.raises(UserExistsError):
        auth_manager.create_bot(test_user.id, base.upper(), "Case Variant Bot")


def test_whitespace_padded_existing_bot_is_rejected_cleanly(
    db, auth_manager, test_user
):
    base = _bot_name("space")
    created = auth_manager.create_bot(test_user.id, base, "Original Bot")
    assert created.username == base

    # Login folds surrounding whitespace into the principal; the collision
    # probe must do the same instead of minting a second spelling of ``base``.
    with pytest.raises(UserExistsError):
        auth_manager.create_bot(test_user.id, f"  {base}  ", "Padded Bot")


def test_new_bot_is_stored_under_canonical_spelling(db, auth_manager, test_user):
    base = _bot_name("store")
    padded = f"  {base}\t"
    created = auth_manager.create_bot(test_user.id, padded, "Padded Bot")

    # The canonical principal is what every other auth path addresses, so a
    # padded submission must not be stored or echoed as a separate name.
    assert created.username == base
    assert (
        db.fetch_one("SELECT 1 FROM auth_users WHERE username = ?", (padded,)) is None
    )
