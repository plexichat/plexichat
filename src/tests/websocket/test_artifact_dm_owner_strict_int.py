"""Personal-artifact owner gate must reject a coercible author_id row.

``ArtifactHandler._has_artifact_access`` is the sole gate for artifacts with
no server or conversation scope: it returns
``connection.user_id == artifact.author_id``. ``get_artifact`` hydrates
``artifact.author_id`` verbatim from ``artifacts.author_id`` via
``row_to_artifact``. A malformed-but-coercible value in that column (``7.0``,
``1.0``, ``True``) compares equal to a *different* caller's genuine integer
id, so a stranger is treated as the author and gains view/edit/relay authority
over somebody else's personal artifact over the gateway. Only a genuine
integer id from the authoritative row may attest ownership.
"""

from types import SimpleNamespace

import pytest

from src.api.websocket.handlers import artifacts as handler_mod

pytestmark = [pytest.mark.unit, pytest.mark.security]

REAL_OWNER = 999
ARTIFACT_ID = 42


@pytest.fixture(autouse=True)
def _capability_open(monkeypatch):
    """Isolate the ownership decision from the license/capability gate."""
    monkeypatch.setattr(
        handler_mod, "_artifact_capability_usable", lambda *_a, **_k: True
    )


def _artifact(author_id):
    return SimpleNamespace(
        id=ARTIFACT_ID,
        author_id=author_id,
        artifact_type="file",
        server_id=None,
        conversation_id=None,
    )


def _connection(user_id):
    return SimpleNamespace(user_id=user_id, is_authenticated=True)


def _handler():
    # The owner check reads no instance state; bypass registry construction.
    return handler_mod.ArtifactHandler.__new__(handler_mod.ArtifactHandler)


# (malformed value in the authoritative row, non-owner caller's genuine id)
_MALFORMED = [
    (float(REAL_OWNER), REAL_OWNER),  # 999.0 == 999
    (1.0, 1),  # 1.0 == 1
    (True, 1),  # True == 1 (bool subclasses int)
]


@pytest.mark.parametrize("author_id, actor_id", _MALFORMED)
@pytest.mark.parametrize("permission", ["artifact.view", "artifact.edit"])
def test_malformed_author_row_denies_personal_artifact_access(
    author_id, actor_id, permission
):
    """A coercible author id must not grant a stranger artifact access."""
    assert (
        _handler()._has_artifact_access(
            _connection(actor_id), _artifact(author_id), permission
        )
        is False
    )


def test_genuine_int_owner_retains_access():
    """Non-vacuity: a genuine integer author id still authorizes its owner."""
    assert (
        _handler()._has_artifact_access(
            _connection(REAL_OWNER), _artifact(REAL_OWNER), "artifact.edit"
        )
        is True
    )


def test_other_genuine_user_denied():
    """A different genuine author id is unchanged by the strict gate."""
    assert (
        _handler()._has_artifact_access(
            _connection(REAL_OWNER + 1), _artifact(REAL_OWNER), "artifact.view"
        )
        is False
    )
