"""Core OAuth identity lookup must fail closed on malformed provider ids.

The HTTP callback normalizes Google/Microsoft (opaque-string) and
GitHub/GitLab (positive-int) ids before calling ``oauth_login``, but
``OAuthMixin.oauth_login`` itself -- the actual
``(provider, external_id)`` TEXT lookup against ``auth_external_accounts``
-- performed no runtime validation of its ``external_id`` argument. A
non-string id reaching it collapses onto a shared stored identity:
SQLite TEXT affinity binds boolean ``True`` and integer ``1`` alike as
``'1'``, so a malformed response resolves to the local account linked
to the string ``"1"``/``"12345"``, and list/dict ids raise a binding
``ProgrammingError`` instead of failing closed. Direct/internal callers
(future routes, bridges, plugins) bypass the route-level guards, so the
lookup boundary itself must accept only a bounded opaque string identity
-- no non-strings, blanks/whitespace/control characters, stringified
missing-value literals, or over-long values -- for both the provider and
the external id, and must do so before any lookup, link, registration,
or session minting.
"""

import uuid

import pytest

from src.core.auth.models import AuthStatus

pytestmark = pytest.mark.auth

_MALFORMED_EXTERNAL_IDS = [
    True,
    12345,
    12345.0,
    b"12345",
    ["12345"],
    {"id": "12345"},
    None,
    "",
    "   ",
    " 12345",
    "12345 ",
    "inner space",
    "None",
    "True",
    "FALSE",
    "null",
    "x" * 513,
]

_MALFORMED_PROVIDERS = [True, 12345, None, "", ["google"], {"id": "google"}]


def _register(auth_manager, label):
    suffix = uuid.uuid4().hex[:10]
    email = f"{label}_{suffix}@test.local"
    user = auth_manager.register(
        username=f"{label}_{suffix}", email=email, password="TestPass123!"
    )
    return user, email


def _links(db, user_id):
    return db.fetch_all(
        "SELECT provider, external_id FROM auth_external_accounts WHERE user_id = ?",
        (user_id,),
    )


def _sessions(db, user_id):
    return db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ?", (user_id,)
    )["c"]


@pytest.fixture()
def linked_victim(db, auth_manager):
    """Victim linked to the string identity '12345', plus its email."""
    victim, email = _register(auth_manager, "malformed_victim")
    seeded = auth_manager.oauth_login(
        provider="google", external_id="12345", email=email, email_verified=True
    )
    assert seeded.status == AuthStatus.SUCCESS
    assert seeded.user.id == victim.id
    assert len(_links(db, victim.id)) == 1
    return victim, email


class TestMalformedExternalIdFailsClosedAtCoreLookup:
    @pytest.mark.parametrize("bad_id", _MALFORMED_EXTERNAL_IDS)
    def test_malformed_external_id_never_resolves_to_linked_account(
        self, db, auth_manager, linked_victim, bad_id
    ):
        victim, _email = linked_victim
        sessions_before = _sessions(db, victim.id)

        result = auth_manager.oauth_login(provider="google", external_id=bad_id)

        assert result.status == AuthStatus.FAILED
        assert result.token is None
        assert result.user is None
        assert _sessions(db, victim.id) == sessions_before
        assert len(_links(db, victim.id)) == 1

    @pytest.mark.parametrize("bad_provider", _MALFORMED_PROVIDERS)
    def test_malformed_provider_never_resolves_to_linked_account(
        self, db, auth_manager, linked_victim, bad_provider
    ):
        victim, _email = linked_victim
        sessions_before = _sessions(db, victim.id)

        result = auth_manager.oauth_login(provider=bad_provider, external_id="12345")

        assert result.status == AuthStatus.FAILED
        assert result.token is None
        assert result.user is None
        assert _sessions(db, victim.id) == sessions_before
        assert len(_links(db, victim.id)) == 1

    def test_valid_string_external_id_still_resolves(
        self, db, auth_manager, linked_victim
    ):
        """Control: the exact string identity still logs the victim in."""
        victim, _email = linked_victim

        result = auth_manager.oauth_login(provider="google", external_id="12345")

        assert result.status == AuthStatus.SUCCESS
        assert result.user.id == victim.id
        assert result.token
