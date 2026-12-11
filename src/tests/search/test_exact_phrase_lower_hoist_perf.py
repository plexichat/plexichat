"""Call-count regression: exact-phrase case folding is invariant per result loop.

``FilterProcessor.apply_filters`` walks ``parsed_query.exact_phrases`` and, for
each phrase, filters the whole result list.  The phrase's lower-cased form does
not depend on the individual result, so it must be computed once per phrase
rather than once per (phrase, result) pair.  Symmetrically, a result's
content lower-cased form does not depend on the phrase, so
``apply_filters`` must fold each content once per result (not once per
phrase) and ``RankingEngine.rank_message_results`` must fold each phrase
once per page (not once per result).
"""

import pytest

from src.core.search.models import ParsedQuery, MessageSearchResult
from src.core.search.query.filters import apply_filters
from src.core.search.query.ranking import RankingEngine


class CountingLowerStr(str):
    """A str that counts ``.lower()`` calls made on the phrase object itself."""

    def __new__(cls, value, counter):
        obj = super().__new__(cls, value)
        obj.lower_calls = counter
        return obj

    def lower(self):
        self.lower_calls[0] += 1
        return super().lower()


@pytest.mark.search
class TestExactPhraseLowerHoist:
    def test_phrase_lower_called_once_per_phrase_not_per_result(self):
        phrases = ["Alpha", "Bravo", "Charlie"]
        lower_calls = [0]
        spies = [CountingLowerStr(p, lower_calls) for p in phrases]

        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content="alpha bravo charlie",
                author_id=1,
                conversation_id=1,
            )
            for i in range(1, 201)
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo" "charlie"',
            search_terms=[],
            exact_phrases=spies,
        )

        filtered = apply_filters(results, parsed, user_id=1)

        # Results are unchanged by the optimisation.
        assert [r.id for r in filtered] == [r.id for r in results]
        # The invariant case-fold happens once per phrase (3), not once per
        # (phrase, result) pair (3 * 200 = 600).
        assert lower_calls[0] == len(phrases), (
            f"phrase.lower() called {lower_calls[0]} times; expected "
            f"{len(phrases)} (once per phrase), not once per (phrase, result)"
        )

    def test_phrase_lower_results_identical_mixed_case(self):
        phrases = ["HeLLo", "WoRLD", "FoO"]
        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content=c,
                author_id=1,
                conversation_id=1,
            )
            for i, c in enumerate(
                [
                    "hello world foo",
                    "HELLO world",
                    "nothing here",
                    "foo WORLD hello",
                    "hello WORLD FOO",
                ],
                start=1,
            )
        ]
        parsed = ParsedQuery(
            raw_query=" ".join(f'"{p}"' for p in phrases),
            search_terms=[],
            exact_phrases=phrases,
        )

        filtered = apply_filters(results, parsed, user_id=1)

        expected = [
            r for r in results if all(p.lower() in r.content.lower() for p in phrases)
        ]
        assert [r.id for r in filtered] == [r.id for r in expected]

    def test_content_lower_called_once_per_result_not_per_phrase(self):
        phrases = ["Alpha", "Bravo", "Charlie"]
        content_calls = [0]
        content = CountingLowerStr("alpha bravo charlie", content_calls)
        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content=content,
                author_id=1,
                conversation_id=1,
            )
            for i in range(1, 201)
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo" "charlie"',
            search_terms=[],
            exact_phrases=phrases,
        )

        filtered = apply_filters(results, parsed, user_id=1)

        assert [r.id for r in filtered] == [r.id for r in results]
        # Content is folded once per result (200), not once per
        # (phrase, surviving result) pair (3 * 200 = 600).
        assert content_calls[0] == len(results), (
            f"content.lower() called {content_calls[0]} times; expected "
            f"{len(results)} (once per result), not once per (phrase, result)"
        )

    def test_ranking_phrase_lower_called_once_per_phrase_not_per_result(self):
        phrases = ["Alpha", "Bravo", "Charlie"]
        lower_calls = [0]
        spies = [CountingLowerStr(p, lower_calls) for p in phrases]
        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content=["alpha bravo charlie", "ALPHA only", "nothing"][(i - 1) % 3],
                score=1.0,
                author_id=1,
                conversation_id=1,
            )
            for i in range(1, 151)
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo" "charlie"',
            search_terms=[],
            exact_phrases=spies,
        )

        ranked = RankingEngine().rank_message_results(list(results), parsed)

        assert lower_calls[0] == len(phrases), (
            f"phrase.lower() called {lower_calls[0]} times; expected "
            f"{len(phrases)} (once per phrase), not once per (phrase, result)"
        )
        # Scores unchanged: full-match rows outrank the rest by 3 phrases.
        by_id = {r.id: r.score for r in ranked}
        assert by_id[1] == 1.0 + 3 * 2.0
        assert by_id[2] == 1.0 + 1 * 2.0
        assert by_id[3] == 1.0

    def test_threaded_pipeline_folds_phrases_and_contents_once_total(self):
        # The manager pipeline runs apply_filters then rank_message_results
        # over the same survivors. Threading the pre-folded phrases and
        # the filter stage's content folds through both stages must fold
        # each phrase once and each content once across the WHOLE pipeline
        # (previously: once per stage, i.e. 2x phrases and 2x contents).
        phrases = ["Alpha", "Bravo", "Charlie"]
        phrase_calls = [0]
        spies = [CountingLowerStr(p, phrase_calls) for p in phrases]
        content_calls = [0]
        content = CountingLowerStr("alpha bravo charlie", content_calls)
        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content=content,
                score=1.0,
                author_id=1,
                conversation_id=1,
            )
            for i in range(1, 201)
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo" "charlie"',
            search_terms=[],
            exact_phrases=spies,
        )

        phrase_lowers = tuple(p.lower() for p in spies)
        content_lowers = {}
        filtered = apply_filters(
            list(results),
            parsed,
            user_id=1,
            phrase_lowers=phrase_lowers,
            content_lowers=content_lowers,
        )
        ranked = RankingEngine().rank_message_results(
            list(filtered),
            parsed,
            phrase_lowers=phrase_lowers,
            content_lowers=content_lowers,
        )

        assert [r.id for r in ranked] == [r.id for r in results]
        assert phrase_calls[0] == len(phrases), (
            f"phrase.lower() called {phrase_calls[0]} times across both "
            f"stages; expected {len(phrases)} (once per phrase, total)"
        )
        assert content_calls[0] == len(results), (
            f"content.lower() called {content_calls[0]} times across both "
            f"stages; expected {len(results)} (once per result, total)"
        )
        assert all(r.score == 7.0 for r in ranked)

    def test_mismatched_threaded_phrase_lowers_fall_back_to_folding(self):
        # A stale caller tuple whose length no longer matches the parsed
        # phrases must be ignored (fold here) rather than silently
        # matching/scoring against the wrong phrases.
        phrases = ["Alpha", "Bravo", "Charlie"]
        results = [
            MessageSearchResult(
                id=1,
                message_id=1,
                content="alpha bravo charlie",
                score=1.0,
                author_id=1,
                conversation_id=1,
            )
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo" "charlie"',
            search_terms=[],
            exact_phrases=phrases,
        )

        filtered = apply_filters(
            list(results), parsed, user_id=1, phrase_lowers=("stale-only",)
        )
        assert [r.id for r in filtered] == [1]

        ranked = RankingEngine().rank_message_results(
            list(filtered), parsed, phrase_lowers=("stale-only",)
        )
        assert ranked[0].score == 7.0

    def test_ranking_content_lowers_miss_folds_as_before(self):
        # Results the filter stage never examined (absent from the shared
        # map) are folded in ranking exactly as before.
        content_calls = [0]
        content = CountingLowerStr("alpha bravo", content_calls)
        results = [
            MessageSearchResult(
                id=i,
                message_id=i,
                content=content,
                score=1.0,
                author_id=1,
                conversation_id=1,
            )
            for i in range(1, 51)
        ]
        parsed = ParsedQuery(
            raw_query='"alpha" "bravo"',
            search_terms=[],
            exact_phrases=["Alpha", "Bravo"],
        )

        ranked = RankingEngine().rank_message_results(
            list(results), parsed, content_lowers={}
        )

        assert content_calls[0] == len(results)
        assert all(r.score == 5.0 for r in ranked)
