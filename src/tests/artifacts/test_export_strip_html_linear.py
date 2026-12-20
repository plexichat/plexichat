"""Regression: stripping HTML tags must stay linear on unclosed ``<`` runs.

``_strip_html_markup`` used ``re.sub(r"<[^>]+>", " ", value)``. On a run of
``<`` with no closing ``>`` every start position rescanned the whole remainder
and backtracked one character at a time -- quadratic. PlexiScribe
``content_html`` is user-authored and reaches the synchronous export route
unfiltered, so a crafted artifact of a few hundred KB could pin a worker for
minutes (32 KB already took ~1.4 s; the artifact cap is megabytes). The scan
now walks with ``str.find`` and resumes after every match.
"""

from __future__ import annotations

import html
import re
import time


def _reference_strip_html_markup(value: str) -> str:
    """The previous regex implementation, kept as the semantic oracle."""
    text = re.sub(r"<[^>]+>", " ", value or "")
    text = html.unescape(text).replace("\xa0", " ")
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def test_strip_html_markup_matches_the_regex_semantics():
    from src.api.routes.artifacts_export import _strip_html_markup

    corpus = [
        "",
        "plain text",
        "<p>a &amp; b</p>",
        "<h1>Hi</h1><p>Body &amp; soul</p>",
        "a<b>c</b>d",
        "<>",
        "<><x>",
        "<",
        "a < b",
        "<a\nb>",
        "<p>&lt;script&gt;</p>",
        "<p>one</p>\n\n<p>two</p>",
        "&nbsp;",
        "<!-- comment -->keep",
        "x<y>z<",
        "<" * 50,
        "<a" * 50,
        "<a><" + "b" * 20,
    ]
    for value in corpus:
        assert _strip_html_markup(value) == _reference_strip_html_markup(value), value


def test_strip_html_markup_is_linear_on_an_unclosed_tag_storm():
    from src.api.routes.artifacts_export import _strip_html_markup

    # The quadratic scan needed ~14 s for 100k chars; the linear walk finishes
    # in milliseconds, so a one-second bound is a robust, non-vacuous probe.
    value = "<" * 100_000
    start = time.perf_counter()
    result = _strip_html_markup(value)
    elapsed = time.perf_counter() - start

    assert result == value
    assert elapsed < 1.0, (
        f"stripping 100k unclosed '<' took {elapsed:.2f}s; the scan is "
        "rescanned per start position (quadratic)"
    )


def test_artifact_export_text_bounds_unclosed_markup_work():
    from src.api.routes.artifacts_export import _artifact_export_text

    # The same storm through the real export entry point, which the export
    # route calls synchronously before any output budget applies.
    payload = {"document": {"content_html": "<a" * 50_000}}
    start = time.perf_counter()
    text = _artifact_export_text("plexiscribe", payload, "")
    elapsed = time.perf_counter() - start

    assert text.strip() == "<a" * 50_000
    assert elapsed < 1.0, f"export text extraction took {elapsed:.2f}s"
