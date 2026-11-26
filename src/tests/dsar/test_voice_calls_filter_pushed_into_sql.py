"""DSAR export must push the voice-call participant filter into SQL.

``POST /users/@me/data-export`` and ``POST /admin/data-export/{id}/generate``
both run the DSAR collectors. The voice collector used to read every
voice_call with *any* consented participants into Python and only then check
whether the export subject was one of them, so a single export could
materialise the whole table. These guards pin the filter in the SQL text and
assert that only the subject's candidate rows cross the DB boundary.
"""

import json

from src.core.dsar.collectors import VoiceCollector


class _SqlFilteringDB:
    """DB stub that applies the collector's SQL user predicate."""

    def __init__(self, rows):
        self.rows = rows
        self.queries = []

    def fetch_all(self, query, params=()):
        self.queries.append((query, tuple(params)))
        assert "consented_participants LIKE" in query, (
            "voice-call participant filter must be pushed into the SQL query"
        )
        assert len(params) == 2, (
            "SQL must bind both the initiator id and the participant needle"
        )
        initiator_id, needle = params
        return [
            dict(row)
            for row in self.rows
            if int(row.get("initiator_id") or 0) == int(initiator_id)
            or (
                row.get("consented_participants") is not None
                and str(needle) in str(row["consented_participants"])
            )
        ]


def _fixture(n=200):
    subject = 4242
    rows = [
        {
            "id": 1000 + i,
            "initiator_id": 90000 + i,
            "consented_participants": json.dumps([90000 + i]),
        }
        for i in range(n)
    ]
    rows.append(
        {
            "id": 1,
            "initiator_id": subject,
            "consented_participants": json.dumps([subject]),
        }
    )
    rows.append(
        {
            "id": 2,
            "initiator_id": 77777,
            "consented_participants": json.dumps([77777, subject]),
        }
    )
    return subject, rows


def test_voice_call_participant_filter_is_pushed_into_sql():
    subject, rows = _fixture()
    db = _SqlFilteringDB(rows)

    result = VoiceCollector(db)._collect_voice_calls(subject)

    assert len(db.queries) == 1
    query, params = db.queries[0]
    assert "consented_participants IS NOT NULL" in query
    assert "consented_participants LIKE" in query
    assert params == (subject, str(subject))
    # Only the subject's two rows were materialised, not the whole table.
    assert len(result) == 2
    assert {int(r["id"]) for r in result} == {1, 2}
