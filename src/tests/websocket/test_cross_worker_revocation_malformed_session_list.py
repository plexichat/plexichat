"""Malformed scalar ``session_ids`` must not widen to a user-wide close.

``_cross_worker_revocation_target`` already failed closed when a
non-empty ``session_ids`` *list* had no canonical entry. But a
present-but-malformed container -- a scalar int/str/float, a bool, a
dict -- is not a list/tuple, so the parser fell through with an empty
parse and returned ``([uid], [])``: dispatch then closed *every*
socket of the user, including still-valid sibling sessions, for a
revocation that meant to bound itself to specific sessions (or was
simply corrupt). Absent/None ``session_ids`` remains the legitimate
user-wide form used by user-wide emitters; any *present* non-list
value now fails closed (``None``: ordinary fan-out, no server-side
close), mirroring the malformed-list rule.
"""

import pytest

from src.api.websocket.dispatcher import _cross_worker_revocation_target

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _alert(session_ids="ABSENT", top_level="ABSENT", user_id="42"):
    detail = {"revoke": True}
    data = {"user_id": user_id, "action": "session_revoked", "detail": detail}
    if session_ids != "ABSENT":
        detail["session_ids"] = session_ids
    if top_level != "ABSENT":
        data["session_ids"] = top_level
    return data


@pytest.mark.parametrize(
    "malformed", [101, "101", "101,202", 101.9, 101.0, True, {"id": 101}, ""]
)
def test_scalar_session_ids_fails_closed_not_user_wide(malformed):
    # Previously each of these returned ([42], []), closing every
    # socket of user 42 instead of only (or, failing that, none of)
    # the bound sessions.
    assert _cross_worker_revocation_target("SECURITY_ALERT", _alert(malformed)) is None


def test_top_level_scalar_session_ids_fails_closed():
    assert (
        _cross_worker_revocation_target("SECURITY_ALERT", _alert(top_level=101)) is None
    )
    assert (
        _cross_worker_revocation_target("SECURITY_ALERT", _alert(top_level="101"))
        is None
    )


def test_malformed_detail_does_not_fall_back_to_top_level():
    # The detail location is authoritative when present; a malformed
    # detail bound must not silently defer to a different list.
    assert (
        _cross_worker_revocation_target(
            "SECURITY_ALERT", _alert(101.9, top_level=[101])
        )
        is None
    )


def test_absent_and_none_session_ids_still_user_wide():
    # Legitimate user-wide emitters omit the bound (or publish None);
    # an explicit empty list keeps its established user-wide meaning.
    assert _cross_worker_revocation_target("SECURITY_ALERT", _alert()) == ([42], [])
    assert _cross_worker_revocation_target("SECURITY_ALERT", _alert(None)) == ([42], [])
    assert _cross_worker_revocation_target("SECURITY_ALERT", _alert([])) == ([42], [])
    assert _cross_worker_revocation_target("SECURITY_LOGOUT", {"user_id": "42"}) == (
        [42],
        [],
    )


def test_none_detail_falls_back_to_valid_top_level_list():
    assert _cross_worker_revocation_target(
        "SECURITY_ALERT", _alert(None, top_level=["101"])
    ) == ([42], [101])


def test_valid_list_session_ids_unchanged():
    assert _cross_worker_revocation_target("SECURITY_ALERT", _alert(["101", 202])) == (
        [42],
        [101, 202],
    )
