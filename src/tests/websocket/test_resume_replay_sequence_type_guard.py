"""Regression: a replay frame with a non-integer ``s`` must not crash RESUME.

``Session.get_replay_events`` compared ``event.get("s", 0)`` directly against
the client's last sequence. Frames restored from a cross-worker shared
snapshot are peer-written state: ``Session.__post_init__`` sanitizes them for
shape/size but never validated the type of ``s``. A string (or ``None``)
sequence therefore raised ``TypeError`` on the resume path and tore down the
resuming connection, even though every sibling consumer of ``s`` on that path
already type-guards it (``_merge_shared_session`` and the dispatcher replay
ceiling both require a plain ``int``). Malformed-sequence frames are now
dropped fail-closed and the well-formed frames around them still replay.
"""

from __future__ import annotations

import pytest

from src.api.websocket.session import Session

pytestmark = pytest.mark.unit


def _session(replay_events):
    return Session(session_id="sid", user_id=101, replay_events=replay_events)


def _frame(sequence, marker):
    return {"op": 0, "t": "MESSAGE_CREATE", "s": sequence, "d": {"marker": marker}}


def test_string_sequence_frame_is_dropped_not_crashing():
    session = _session([_frame("5", "bad"), _frame(7, "good")])

    replayed = session.get_replay_events(0)

    assert replayed == [_frame(7, "good")]


def test_none_and_bool_sequences_are_dropped():
    session = _session([_frame(None, "none"), _frame(True, "bool"), _frame(3, "good")])

    replayed = session.get_replay_events(0)

    assert replayed == [_frame(3, "good")]


def test_float_sequence_frame_is_dropped():
    session = _session([_frame(9.0, "float"), _frame(10, "good")])

    replayed = session.get_replay_events(0)

    assert replayed == [_frame(10, "good")]


def test_after_sequence_still_excludes_well_formed_frames():
    session = _session([_frame(1, "old"), _frame(2, "new")])

    replayed = session.get_replay_events(1)

    assert replayed == [_frame(2, "new")]
