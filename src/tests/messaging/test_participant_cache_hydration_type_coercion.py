"""Cached participation verdicts must not coerce peer-written types.

``ParticipantService.is_participant`` and ``are_participants_bulk`` read the
per-(conversation, user) verdict back from the shared messaging cache
(``BaseService._cache_get``: process-local mirror, then the peer-writable
shared tier decoded only for shape/size bounds by
``decode_cached_service_value`` -- which permits strings, ints, floats and
lists). The sole legitimate writers in these functions store a plain
``True``/``False`` bool via ``_cache_set``.

The readers laundered anything else into an authorization verdict:

* ``is_participant`` returned the cached value verbatim, so the truthy
  string ``"false"``/``"0"`` (or ``[1]``) granted participation to a
  non-participant on every read, and a coerced deny (``0``) could equally
  deny a real participant;
* ``are_participants_bulk`` wrapped it in ``bool(cached)``, granting on
  ``"false"``/``2``/``1.9``/``[1]``.

Hydration now requires exactly ``bool`` and treats anything else as a
cache miss that recomputes from the authoritative rows.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

from src.core.messaging.services.participant import ParticipantService

pytestmark = pytest.mark.unit

CONV = 555
USER = 99

_BAD_VERDICTS = ["false", "0", "true", 1, 0, 2, 1.9, [], [1], {"m": 1}]


class _Repo:
    def __init__(self, exists=False):
        self._exists = exists
        self.exists_calls = 0
        self.participant_row_calls = 0

    def _fetch_one(self, query, params=None):
        if "srv_channels" in query:
            return None
        if "msg_conversations" in query:
            return {"deleted": 0, "conversation_type": "dm"}
        return None

    def exists(self, conversation_id, user_id):
        self.exists_calls += 1
        return self._exists

    def get_conversation_metadata(self, conversation_id):
        return {}

    def check_server_membership(self, server_id, user_id):
        return False

    def _build_in_clause(self, items):
        if not items:
            return "(NULL)", ()
        return "(" + ",".join("?" * len(items)) + ")", tuple(items)

    def _fetch_all(self, query, params=None):
        if "msg_participants" in query:
            self.participant_row_calls += 1
            if self._exists:
                return [{"conversation_id": CONV}]
            return []
        return []


class _Service(ParticipantService):
    def __init__(self, cached, exists=False):
        self._repo = _Repo(exists=exists)
        self._cache = {}
        if cached is not _SENTINEL:
            self._cache[(CONV, USER)] = cached

    def _cache_get(self, key, default=None):
        return self._cache.get(key, default)

    def _cache_set(self, key, value):
        self._cache[key] = value


class _Sentinel:
    pass


_SENTINEL = _Sentinel()


# --- is_participant: sole legitimate cached shape is a plain bool ----------


@pytest.mark.parametrize("bad", _BAD_VERDICTS)
def test_coerced_cached_verdict_is_a_miss_not_a_grant(bad):
    """A truthy coerced verdict must not grant: the DB (non-participant)
    decides, and the recomputed plain bool replaces the bad entry."""
    service = _Service(bad, exists=False)
    assert service.is_participant(CONV, USER) is False
    assert service._repo.exists_calls == 1
    assert service._cache[(CONV, USER)] is False


@pytest.mark.parametrize("bad", _BAD_VERDICTS)
def test_coerced_cached_deny_does_not_deny_a_real_participant(bad):
    """Symmetric: a coerced deny (``0``/``"0"``/``[]``) is also a miss, so
    a genuine participant row still grants."""
    service = _Service(bad, exists=True)
    assert service.is_participant(CONV, USER) is True
    assert service._repo.exists_calls == 1


def test_plain_bool_cached_verdict_still_hydrates():
    """Non-vacuity: a genuine bool prime is served without a DB probe,
    for both the grant and the denial."""
    grant = _Service(True, exists=False)
    assert grant.is_participant(CONV, USER) is True
    assert grant._repo.exists_calls == 0

    deny = _Service(False, exists=True)
    assert deny.is_participant(CONV, USER) is False
    assert deny._repo.exists_calls == 0


# --- are_participants_bulk: bool(cached) must not coerce --------------------


@pytest.mark.parametrize("bad", _BAD_VERDICTS)
def test_coerced_cached_bulk_verdict_is_recomputed(bad):
    """``bool(cached)`` granted on ``"false"``/``2``/``[1]``; now a
    non-bool entry goes back to the live participant rows (non-participant
    here) and is replaced by the plain bool verdict."""
    service = _Service(bad, exists=False)
    verdict = service.are_participants_bulk([CONV], USER)
    assert verdict[CONV] is False
    assert service._repo.participant_row_calls == 1
    assert service._cache[(CONV, USER)] is False


@pytest.mark.parametrize("bad", _BAD_VERDICTS)
def test_coerced_cached_bulk_deny_does_not_deny_a_real_participant(bad):
    service = _Service(bad, exists=True)
    verdict = service.are_participants_bulk([CONV], USER)
    assert verdict[CONV] is True
    assert service._repo.participant_row_calls == 1


def test_plain_bool_cached_bulk_verdict_still_hydrates():
    grant = _Service(True, exists=False)
    assert grant.are_participants_bulk([CONV], USER)[CONV] is True
    assert grant._repo.participant_row_calls == 0

    deny = _Service(False, exists=True)
    assert deny.are_participants_bulk([CONV], USER)[CONV] is False
    assert deny._repo.participant_row_calls == 0
