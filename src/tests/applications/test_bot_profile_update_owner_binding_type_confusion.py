"""Bot-profile *writes* must reject a malformed owner row, not just reads.

``BotManagementMixin.get_bot_profile`` was hardened to require a genuine
``int`` ``app_applications.owner_id`` before disclosing a private profile
(``type(app_owner_id) is not int`` -> fail closed). The sibling owner-only
write path ``update_bot_profile`` still gates on a loose
``app.owner_id != user_id`` comparison against that same authoritative column.

A malformed-but-coercible value in the column (a float id such as ``100.0``,
``True``, or the numeric text ``"100"``) compares equal to a non-owner's
integer id, so a stranger is treated as the application owner and may rewrite
the bot's public profile (description, links, tags, visibility). Only a genuine
integer id from the authoritative row may attest to ownership; ``type()`` (not
``isinstance``) also rejects ``bool``, which is an ``int`` subclass.

This is the write-side counterpart to
``test_bot_profile_owner_row_type_confusion.py`` (which only covers reads).
"""

from types import SimpleNamespace

import pytest

from src.core.applications.exceptions import ApplicationAccessDeniedError
from src.core.applications.manager.bot_management import BotManagementMixin

pytestmark = pytest.mark.unit

_APP_ID = 500
_REAL_OWNER_ID = 999
_PROFILE = {
    "application_id": _APP_ID,
    "description": "victim description",
    "short_description": "victim",
    "avatar_url": None,
    "banner_url": None,
    "website_url": None,
    "support_url": None,
    "github_url": None,
    "tags": None,
    "nsfw": 0,
    "private": 0,  # public profile: the private-profile read gate does not run
    "updated_at": 0,
}


class _DB:
    def __init__(self):
        self.writes = []

    def execute(self, query, params=None):
        self.writes.append((query, params))
        return 1

    def fetch_one(self, query, params=None):
        return None


class _Service(BotManagementMixin):
    """Minimal mixin host: supplies the authoritative owner row directly."""

    def __init__(self, owner_value):
        self._db = _DB()
        self._owner_row = SimpleNamespace(owner_id=owner_value)

    def get_application(self, application_id, user_id=None):
        # Mirrors AppCRUDMixin.get_application(application_id) for an internal
        # caller: the raw app_applications.owner_id value is returned untouched.
        return self._owner_row

    def get_bot_profile(self, application_id, viewer_id=None):
        # A public profile exists and is returned for any viewer, so the only
        # gate under test is the owner binding in update_bot_profile itself.
        return dict(_PROFILE)

    def _get_timestamp(self):
        return 0


# (malformed value stored in app_applications.owner_id, attacker's genuine id).
# In every case the stored value compares equal to the attacker's id while the
# real owner is _REAL_OWNER_ID, so a loose != grants the attacker owner authority.
_MALFORMED = [
    (float(100), 100),  # 100.0 == 100
    (100.0, 100),  # explicit float form
    (True, 1),  # True == 1 (bool is an int subclass)
    (1.0, 1),  # 1.0 == 1
    ("100", 100),  # numeric text
]


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_bot_profile_write(owner_value, attacker_id):
    """A malformed owner id must not let a stranger rewrite the bot profile."""
    service = _Service(owner_value)
    with pytest.raises(ApplicationAccessDeniedError):
        service.update_bot_profile(
            _APP_ID, attacker_id, description="hijacked-description"
        )
    assert service._db.writes == [], "a non-owner profile write was committed"


def test_genuine_int_owner_still_updates_profile():
    """Non-vacuity: a genuine integer owner row retains full write authority."""
    service = _Service(_REAL_OWNER_ID)
    service.update_bot_profile(
        _APP_ID, _REAL_OWNER_ID, description="owner-updated-description"
    )
    assert service._db.writes, "a genuine owner's write was not committed"


def test_non_owner_integer_row_still_denied():
    """Non-vacuity: a well-formed row for a different owner still denies."""
    service = _Service(_REAL_OWNER_ID)
    with pytest.raises(ApplicationAccessDeniedError):
        service.update_bot_profile(_APP_ID, 100, description="hijacked-description")
    assert service._db.writes == []
