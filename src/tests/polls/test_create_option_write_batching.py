"""create_poll batches its per-option poll_options writes into one statement.

Creating an N-option poll used to issue N separate ``INSERT INTO poll_options``
statements inside the creation transaction. The vote / change_vote paths were
already batched; creation was missed. This pins the write count and the stored
row values (including the encryption-at-rest rule) so a future refactor cannot
reintroduce the per-option round trips or leak plaintext.
"""

from types import SimpleNamespace

from src.core.polls.manager.creation import CreationMixin

POLL = 3000
MSG = 3001
USER = 42
OPTIONS = ["Alpha", "Beta", "Gamma"]


class _Cursor:
    rowcount = 1

    def close(self):
        pass


class _CountingDB:
    """Records every INSERT statement and its rows during create_poll()."""

    def __init__(self):
        self.calls = []
        self.option_inserts = []

    def fetch_one(self, sql, params=()):
        self.calls.append(("fetch_one", sql, tuple(params)))
        if "FROM poll_polls" in sql:
            return None  # no existing poll attached to this message
        raise AssertionError(f"unexpected fetch_one: {sql}")

    def fetch_all(self, sql, params=()):
        self.calls.append(("fetch_all", sql, tuple(params)))
        return []

    def begin_transaction(self):
        self.calls.append(("begin_transaction",))

    def execute(self, sql, params=(), auto_commit=True):
        self.calls.append(("execute", sql, tuple(params), auto_commit))
        if "INSERT INTO poll_options" in sql:
            self.option_inserts.append(("execute", [tuple(params)]))
        return _Cursor()

    def execute_many(self, sql, params, auto_commit=True):
        self.calls.append(
            ("execute_many", sql, [tuple(p) for p in params], auto_commit)
        )
        if "INSERT INTO poll_options" in sql:
            self.option_inserts.append(("execute_many", [tuple(p) for p in params]))
        return _Cursor()

    def commit(self):
        self.calls.append(("commit",))

    def rollback(self):
        self.calls.append(("rollback",))


class _Manager(CreationMixin):
    """Real create_poll write path with cheap stubs for reads / emission."""

    def __init__(self, db, encrypt=False):
        self._db = db
        # DM-shaped message: the caller is the author and there is no backing
        # server channel, so the live channel-view and messages.send gates on
        # poll writes pass without a servers store.
        self._messaging = SimpleNamespace(
            get_message=lambda uid, mid: SimpleNamespace(
                id=mid, author_id=uid, conversation_id=None
            )
        )
        self._config = {}
        self._encrypt_polls = encrypt
        self._generated = 0
        self.invalidated = []

    def _get_timestamp(self):
        return 1000

    def _generate_id(self):
        self._generated += 1
        return 5000 + self._generated

    def get_poll(self, poll_id, user_id):
        return SimpleNamespace(id=poll_id, message_id=MSG, created_by=user_id)

    def _invalidate_poll_read_cache(self, *poll_ids):
        self.invalidated.append(poll_ids)


def test_create_poll_batches_per_option_writes():
    db = _CountingDB()
    mgr = _Manager(db)

    poll = mgr.create_poll(USER, MSG, "Question?", OPTIONS)

    assert poll is not None
    # Exactly one INSERT statement for all N option rows (was N before).
    assert len(db.option_inserts) == 1
    kind, rows = db.option_inserts[0]
    assert kind == "execute_many"
    assert len(rows) == len(OPTIONS)

    # Row shape and values are preserved by the batching.
    for row, text, position in zip(rows, OPTIONS, range(len(OPTIONS))):
        assert row[1] == poll.id          # poll_id
        assert row[2] == text             # plaintext (encryption disabled)
        assert row[3] is None             # no ciphertext
        assert row[4] == position         # position preserved
    assert len({row[0] for row in rows}) == len(OPTIONS), "ids must stay unique"

    # No per-option execute() remains for poll_options.
    assert not any(
        c[0] == "execute" and "INSERT INTO poll_options" in c[1] for c in db.calls
    )

    # Both writes still happen inside one transaction (lifecycle preserved).
    kinds = [c[0] for c in db.calls]
    assert kinds.index("begin_transaction") < kinds.index("execute_many")
    assert kinds.index("execute_many") < kinds.index("commit")


def test_create_poll_batched_options_keep_encryption_at_rest(monkeypatch):
    monkeypatch.setattr(
        "src.utils.encryption.encrypt_data", lambda text, *a, **k: "enc:" + text
    )
    db = _CountingDB()
    mgr = _Manager(db, encrypt=True)

    mgr.create_poll(USER, MSG, "Question?", OPTIONS)

    assert len(db.option_inserts) == 1
    kind, rows = db.option_inserts[0]
    assert kind == "execute_many"
    assert len(rows) == len(OPTIONS)
    # No plaintext persisted, and each option's ciphertext is in its own row.
    assert [row[2] for row in rows] == ["", "", ""]
    assert [row[3] for row in rows] == ["enc:" + t for t in OPTIONS]
    assert [row[4] for row in rows] == [0, 1, 2]
