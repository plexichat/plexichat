"""Watermark reconciliation at the boundaries that consume ``sequence``.

``Session.__post_init__`` and ``add_replay_event`` keep ``sequence`` at or
above the newest buffered frame for frames arriving through them, but a
buffer assembled/mutated outside those paths (a stale copy appended to
directly, as cross-worker merge itself simulates) can lag again. The
consumers that seed a resuming socket's counter/replay ceiling
(``resume_session``), publish a shared snapshot
(``_session_to_payload``), and fold a shared snapshot over a local copy
(``_merge_shared_session``) each trusted the lagging mark verbatim: the
merged/persisted session could ship ``sequence`` below a buffered ``s``,
and a same-worker RESUME seeded its counter and ceiling under that frame
so the next live dispatch reissued its ``s``.
"""

from __future__ import annotations

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


def test_merge_reconciles_preexisting_shared_buffer():
    """Merge must cover frames the shared buffer already carried.

    ``base_sequence`` already folds the shared buffer's newest frame in
    as the dedupe gate, but the final watermark was only
    ``max(shared.sequence, local.sequence)``: a shared copy whose buffer
    (s=9) runs ahead of its sequence (4) merged with a local copy at
    sequence 5 persisted 5 with s=9 still buffered.
    """
    mgr = SessionManager()
    shared = Session(
        session_id=SID,
        user_id=USER,
        sequence=3,
        replay_events=[{"s": 4, "t": "SIBLING"}],
    )
    shared.replay_events.append({"s": 9, "t": "SIBLING-LATE"})
    local = Session(session_id=SID, user_id=USER, sequence=5)

    merged = mgr._merge_shared_session(local, shared)

    assert merged.sequence == 9
    assert mgr._session_to_payload(merged)["sequence"] == 9


def test_payload_reconciles_directly_appended_buffer():
    """A snapshot published for siblings must not carry a lagging mark."""
    mgr = SessionManager()
    session = Session(session_id=SID, user_id=USER, sequence=1)
    session.replay_events.append({"s": 7, "t": "SEVEN"})
    # Malformed frames are ignored by the reconcile, as on the read path.
    session.replay_events.append({"s": "8", "t": "STRING"})
    session.replay_events.append({"s": True, "t": "BOOL"})

    payload = mgr._session_to_payload(session)

    assert payload["sequence"] == 7
    assert session.sequence == 7
    # Sequence legitimately ahead of the buffer is never wound back.
    ahead = Session(
        session_id=SID,
        user_id=USER,
        sequence=99,
        replay_events=[{"s": 1, "t": "ONE"}],
    )
    assert mgr._session_to_payload(ahead)["sequence"] == 99


def test_resume_seeds_counter_and_ceiling_above_buffered_frame(
    session_manager, mock_websocket
):
    """Same-worker RESUME must not seed under a buffered frame."""
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)
    session.replay_events.append({"s": 7, "t": "SEVEN"})

    second = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    resumed = session_manager.resume_session(second, session.session_id, 0)

    assert resumed is not None
    assert resumed.sequence == 7
    assert second.sequence == 7
    assert second.resume_replay_ceiling == 7
