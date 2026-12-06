"""PERF: poll row hydration must not import decrypt_data per question/option.

``ReadingMixin._row_to_poll`` is called once per poll in the batched
``get_results_bulk`` path (the message-list/search serializer) and once for a
single ``get_poll``. When poll encryption is enabled (the production default),
hydration executed::

    from src.utils.encryption import decrypt_data

once for the encrypted question and once for *every* encrypted option. A single
message-list page with many poll-bearing messages therefore paid hundreds of
import dispatches on top of the already-batched DB work. The manager already
imports from ``src.utils.encryption`` elsewhere; binding ``decrypt_data`` at
module scope adds no circular-import surface and leaves decryption behaviour
byte-for-byte identical.

The test patches ``builtins.__import__`` (the exact hook ``IMPORT_NAME`` calls)
and counts dispatches -- the deterministic technique used by the sibling
import-hotspot tests. It fails before the fix (one dispatch for the question
plus one per option) and passes after (zero), while pinning output parity.
"""

import builtins

from src.core.polls.manager.reading import ReadingMixin
from src.utils.encryption import encrypt_data

N_OPTIONS = 6
QUESTION = "Which option should we pick?"
OPTION_TEXT = "option"


class _Manager:
    _row_to_poll = ReadingMixin._row_to_poll
    _get_timestamp = ReadingMixin._get_timestamp
    _encrypt_polls = True

    def __init__(self, db):
        self._db = db


def _poll_row():
    return {
        "id": 1000,
        "message_id": 1001,
        "question": QUESTION,
        "question_encrypted": encrypt_data(QUESTION),
        "created_by": 7,
        "created_at": 100,
        "ends_at": None,
        "ended_at": None,
        "allow_multiple_choice": False,
        "results_visibility": "always",
    }


def _option_rows():
    return [
        {
            "id": 10 + i,
            "poll_id": 1000,
            "text": f"{OPTION_TEXT} {i}",
            "text_encrypted": encrypt_data(f"{OPTION_TEXT} {i}"),
            "position": i,
        }
        for i in range(N_OPTIONS)
    ]


def _hydrate(manager):
    return manager._row_to_poll(_poll_row(), options=_option_rows())


def _count_decrypt_data_imports(manager):
    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        # Count only the exact statement being hoisted:
        #   from src.utils.encryption import decrypt_data
        # Decryption internals lazily import fcntl per call; that is unrelated
        # to this per-item import statement and is deliberately excluded.
        if name == "src.utils.encryption" and "decrypt_data" in (fromlist or ()):
            counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        _hydrate(manager)
    finally:
        builtins.__import__ = real_import
    return counter["n"]


def test_poll_hydration_runs_no_imports_per_item(db):
    manager = _Manager(db)
    # Warm up so first-time EncryptionManager construction is not attributed
    # to the per-item hydration path we measure.
    _hydrate(manager)
    # Before the fix: 1 (question) + N_OPTIONS (one per option) imports.
    # After: zero, independent of option count.
    assert _count_decrypt_data_imports(manager) == 0


def test_poll_hydration_output_parity(db):
    manager = _Manager(db)
    poll = _hydrate(manager)
    assert poll.question == QUESTION
    assert [o.text for o in poll.options] == [
        f"{OPTION_TEXT} {i}" for i in range(N_OPTIONS)
    ]
