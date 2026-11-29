"""SEC-ZB213: single-use bot-request approval must be consumed exactly once.

``review_bot_request`` used to check ``row["status"] == "pending"`` from a
plain SELECT and then issue a bare ``UPDATE app_bot_requests ... WHERE id = ?``.
Two concurrent approvers could both read 'pending', both flip the row to
'approved', and both run ``approve_bot``. Because ``app_approved_bots`` has no
UNIQUE(server_id, application_id) constraint (and ``approve_bot`` only does a
read-side ``existing`` check), that double-accept really grants the bot twice
and bypasses the per-server bot cap.

The fix makes consumption a conditional single-writer UPDATE guarded on
``status = 'pending'`` with an affirmative rowcount check, so exactly one
concurrent review wins and the loser never reaches the grant.
"""

import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.applications.exceptions import BotRequestError, PermissionDeniedError

pytestmark = pytest.mark.unit

_SOURCE = (
    Path(__file__).resolve().parents[2] / "core/applications/manager/bot_management.py"
)
_PENDING_SELECT = "SELECT * FROM app_bot_requests WHERE id = ?"


@pytest.fixture(autouse=True)
def _enable_bots_license():
    """Bot approval flows gate on the (unlicensed-by-default) bots feature."""
    with patch("utils.licensing.has_feature", return_value=True):
        yield


def _users(auth_manager):
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        owner = auth_manager.register(
            "zb213_owner", "zb213_owner@example.com", "TestPass123!"
        )
        requester = auth_manager.register(
            "zb213_requester", "zb213_requester@example.com", "TestPass123!"
        )
    return owner, requester


def test_concurrent_reviews_consume_single_use_request_once(
    db, app_manager, server_manager, auth_manager, monkeypatch
):
    """Two simultaneous approvers must not both consume one pending request."""
    app_manager._servers = server_manager
    owner, requester = _users(auth_manager)
    server = server_manager.create_server(owner.id, "ZB213 Server")
    app = app_manager.create_application(owner.id, "ZB213 App")
    request = app_manager.request_bot(server.id, app.id, requester.id)

    # Force the losing-racer interleaving: both reviews read the pending row
    # before either reaches the state transition. The rowcount guard (not the
    # advisory SELECT) is the authoritative single-use decision.
    real_fetch_one = app_manager._db.fetch_one
    barrier = threading.Barrier(2)
    armed = {"on": False}

    def gated_fetch_one(sql, params=()):
        if armed["on"] and isinstance(sql, str) and sql.strip() == _PENDING_SELECT:
            barrier.wait(timeout=15)
        return real_fetch_one(sql, params)

    monkeypatch.setattr(app_manager._db, "fetch_one", gated_fetch_one)

    grant_calls = []
    real_approve_bot = app_manager.approve_bot

    def spy_approve_bot(*args, **kwargs):
        grant_calls.append(1)
        return real_approve_bot(*args, **kwargs)

    monkeypatch.setattr(app_manager, "approve_bot", spy_approve_bot)

    results = []
    errors = []

    def worker():
        try:
            app_manager.review_bot_request(
                server_id=server.id,
                request_id=request.id,
                reviewer_id=owner.id,
                approve=True,
            )
            results.append("approved")
        except (BotRequestError, PermissionDeniedError):
            results.append("rejected")
        except Exception as exc:
            errors.append(exc)

    armed["on"] = True
    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)
    assert not any(t.is_alive() for t in threads), "review worker hung"
    assert not errors, f"unexpected worker errors: {errors!r}"

    assert sorted(results) == ["approved", "rejected"], (
        f"double-accept: both concurrent reviews consumed the request {results}"
    )
    assert len(grant_calls) == 1, (
        f"double grant: approve_bot reached {len(grant_calls)} times"
    )


def test_review_uses_conditional_single_writer_transition():
    """Ratchet: the pending->reviewed transition must be a guarded UPDATE."""
    source = _SOURCE.read_text(encoding="utf-8")
    assert '"UPDATE app_bot_requests SET status = ?, reviewed_by = ?, "' in source, (
        "review_bot_request reverted to an unguarded status transition"
    )
    assert "WHERE id = ? AND {_BOT_REVIEW_AUTHORITY_GUARD_SQL}" in source, (
        "the conditional transition lost its live authority predicate"
    )
