"""Regression: hard-splitting an oversized PDF line must stay linear.

``_pdf_wrap`` splits a word wider than the text area by measuring prefixes.
The old loop re-measured ever-longer prefixes of the whole remainder after
every cut, so the work grew with the token length for each cut -- cubic in the
token length overall. A crafted export of one multi-megabyte unbroken token
could pin a worker for hours before the PDF assembly budget ever charged a
line. The split now walks characters once with cached advances.
"""

from __future__ import annotations


def test_pdf_wrap_hard_splits_a_long_token_into_fitting_lines():
    from reportlab.pdfbase.pdfmetrics import stringWidth

    from src.api.routes.artifacts_export import (
        _PDF_BODY_SIZE,
        _PDF_FONT,
        _pdf_wrap,
    )

    text = "x" * 5_000
    lines = list(_pdf_wrap(text, _PDF_BODY_SIZE, 500.0))

    assert "".join(lines) == text
    assert len(lines) > 1
    assert all(
        stringWidth(line, _PDF_FONT, _PDF_BODY_SIZE) <= 500.0 + 1e-6 for line in lines
    )


def test_pdf_wrap_measures_a_long_token_linearly(monkeypatch):
    from reportlab.pdfbase import pdfmetrics

    from src.api.routes.artifacts_export import _PDF_BODY_SIZE, _pdf_wrap

    real_string_width = pdfmetrics.stringWidth
    measured = 0

    def counting_string_width(text, font_name, font_size, *args, **kwargs):
        nonlocal measured
        measured += len(text)
        return real_string_width(text, font_name, font_size, *args, **kwargs)

    monkeypatch.setattr(pdfmetrics, "stringWidth", counting_string_width)

    text = "W" * 1_500
    lines = list(_pdf_wrap(text, _PDF_BODY_SIZE, 500.0))

    assert "".join(lines) == text
    # Prefix re-measuring measured millions of characters for this input; the
    # linear walk measures the token once for the fit check and once per
    # character for the split.
    assert measured <= 4 * len(text)


def test_pdf_wrap_terminates_when_one_character_exceeds_the_width():
    from src.api.routes.artifacts_export import _PDF_BODY_SIZE, _pdf_wrap

    text = "abc" * 50
    lines = list(_pdf_wrap(text, _PDF_BODY_SIZE, 0.01))

    assert "".join(lines) == text
    assert all(len(line) == 1 for line in lines)
