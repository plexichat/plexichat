"""Application owner binding must reject a malformed owner row.

``AppCRUDMixin`` gates every owner-only operation (metadata read, update,
delete, client-secret regeneration, bot creation) on a loose
``app.owner_id != user_id`` comparison against the authoritative
``app_applications.owner_id`` column. The sibling private-bot-profile gate was
already hardened to require a genuine ``int`` owner id, but these owner-binding
checks were not: a malformed-but-coercible value in that column (a float id such
as ``100.0``, or ``True``) compares equal to a non-owner's id, so a stranger is
treated as the application's owner and can rewrite redirect URIs, rotate the
client secret, or delete the application.

Only a genuine integer id from the authoritative row may attest to ownership.
``type()`` (rather than ``isinstance``) also rejects ``bool``.
"""

import json

import pytest

from src.core.applications.exceptions import ApplicationAccessDeniedError
from src.core.applications.manager.application_crud import AppCRUDMixin

pytestmark = pytest.mark.unit

_APP_ID = 500
_REAL_OWNER_ID = 999


def _row(owner_value, name="Victim App"):
    """A fully populated app_applications row with a chosen owner_id value."""
    return {
        "id": _APP_ID,
        "owner_id": owner_value,
        "name": name,
        "description": "victim description",
        "icon_url": None,
        "bot_id": None,
        "bot_public": 1,
        "bot_require_code_grant": 0,
        "terms_of_service_url": None,
        "privacy_policy_url": None,
        "redirect_uris": json.dumps(["https://victim.example/callback"]),
        "allowed_scopes": json.dumps([]),
        "interactions_endpoint_url": None,
        "created_at": 0,
        "updated_at": 0,
    }


class _DB:
    def __init__(self, owner_value):
        self.row = _row(owner_value)
        self.writes = []

    def fetch_one(self, query, params=None):
        if "app_applications" in query:
            return dict(self.row)
        return None

    def execute(self, query, params=None):
        self.writes.append((query, params))
        if query.startswith("UPDATE app_applications SET name = ?"):
            self.row["name"] = params[0]
        return 1


class _Service(AppCRUDMixin):
    def __init__(self, owner_value):
        self._db = _DB(owner_value)
        self._auth = None
        self._app_meta_cache = None

    def _get_timestamp(self):
        return 0

    def _invalidate_bot_directory_cache(self):
        pass


# (malformed owner value stored in the row, attacker's genuine integer id).
# In every case the stored value coerces/compares equal to the attacker's id
# while the real owner is _REAL_OWNER_ID, so a loose comparison grants the
# attacker owner authority.
_MALFORMED = [
    (float(100), 100),  # 100.0 == 100
    (100.0, 100),  # explicit float form
    (True, 1),  # True == 1 (bool is an int subclass)
    (1.0, 1),  # 1.0 == 1
    ("100", 100),  # coerces to 100 via int()
    (" 100 ", 100),  # whitespace-padded numeric text
]


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_owner_only_update(owner_value, attacker_id):
    """A malformed owner id must not let a stranger rewrite the application."""
    service = _Service(owner_value)
    with pytest.raises(ApplicationAccessDeniedError):
        service.update_application(attacker_id, _APP_ID, name="hijacked")
    assert service._db.writes == [], "a non-owner write was committed"


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_owner_scoped_metadata_read(
    owner_value, attacker_id
):
    """A malformed owner id must not leak owner-scoped application metadata."""
    service = _Service(owner_value)
    with pytest.raises(ApplicationAccessDeniedError):
        service.get_application(_APP_ID, user_id=attacker_id)


def test_genuine_int_owner_still_updates():
    """Non-vacuity: a genuine integer owner row retains full authority."""
    service = _Service(_REAL_OWNER_ID)
    updated = service.update_application(_REAL_OWNER_ID, _APP_ID, name="owner-renamed")
    assert updated.name == "owner-renamed"
    assert service._db.writes


def test_non_owner_integer_row_still_denied():
    """Non-vacuity: a well-formed row for a different owner still denies."""
    service = _Service(_REAL_OWNER_ID)
    with pytest.raises(ApplicationAccessDeniedError):
        service.update_application(100, _APP_ID, name="hijacked")
    assert service._db.writes == []
