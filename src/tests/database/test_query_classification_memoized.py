"""Regression guard: query classification is computed once per SQL text.

``Database.execute()`` and ``fetch_one()``/``fetch_all()`` used to re-classify
the *same* SQL text on every call: mutability did a regex substitution over the
whole statement, and read-cache eligibility ran ~26 table-name regex searches.
Both verdicts are pure in the SQL text, so a bounded memo pays for them once
per distinct statement instead of once per request. These tests count the
underlying predicate calls (not wall-clock time) so they stay stable on a
loaded runner, and assert the fail-closed verdicts are unchanged.
"""

import pytest

import utils.config as config
from src.core.database.core import Database
from src.core.database.core import execution as ex

_READ_SQL = "SELECT value FROM perf_items WHERE id = ?"
_OTHER_READ_SQL = "SELECT value FROM perf_items WHERE value = ?"
_AUTH_SQL = "SELECT id FROM auth_sessions WHERE token_hash = ?"


@pytest.fixture
def perf_db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "classification.db"),
            }
        },
    )
    Database.reset()
    db = Database()
    db.connect()
    db.execute("CREATE TABLE perf_items (id INTEGER PRIMARY KEY, value TEXT)")
    db.execute_many(
        "INSERT INTO perf_items (id, value) VALUES (?, ?)",
        [(i, f"v{i}") for i in range(1, 21)],
    )
    yield db
    db.close()
    Database.reset()


class TestClassificationMemoized:
    def test_repeated_fetch_classifies_each_sql_text_once(self, perf_db, monkeypatch):
        calls = []
        original = ex._query_reads_auth_state

        def counting(query):
            calls.append(query)
            return original(query)

        monkeypatch.setattr(ex, "_query_reads_auth_state", counting)
        ex._query_is_cacheable.cache_clear()

        for i in range(30):
            perf_db.fetch_one(_READ_SQL, (i % 20 + 1,))
        assert calls == [_READ_SQL], (
            "fetch_one re-ran the cacheability predicates on every call: "
            f"{len(calls)} classifications of identical SQL, expected 1"
        )

        for i in range(30):
            perf_db.fetch_all(_OTHER_READ_SQL, (f"v{i % 20 + 1}",))
        assert calls == [_READ_SQL, _OTHER_READ_SQL], (
            "fetch_all re-ran classification, or distinct SQL texts collided "
            f"in the memo: {calls}"
        )

    def test_mutability_classification_is_memoized(self, monkeypatch):
        calls = []
        original = ex._has_multiple_statements

        def counting(query):
            calls.append(query)
            return original(query)

        monkeypatch.setattr(ex, "_has_multiple_statements", counting)
        ex._query_mutates_data.cache_clear()

        for _ in range(30):
            assert ex._query_mutates_data(_READ_SQL) is False
        assert calls == [_READ_SQL], (
            "identical statements were re-classified for mutability "
            f"{len(calls)} times, expected 1"
        )

        assert ex._query_mutates_data("UPDATE perf_items SET value = 'x'") is True

    def test_fail_closed_verdicts_unchanged(self):
        # The memo must not change *what* is classified, only how often.
        assert ex._query_is_cacheable(_READ_SQL) is True
        assert ex._query_is_cacheable(_AUTH_SQL) is False
        assert ex._query_is_cacheable("SELECT * FROM webhook_webhooks") is False
        assert ex._query_is_cacheable("SELECT * FROM srv_bans") is False
