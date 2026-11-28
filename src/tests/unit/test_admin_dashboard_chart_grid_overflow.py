"""Admin dashboard chart tiles must not force a 500px minimum grid track.

The two primary metric tiles (``chart-tps`` and ``chart-latency`` canvases)
sit in a grid declared inline as ``repeat(auto-fit, minmax(500px, 1fr))``.
The admin sidebar plus content padding leave well under 500px at
tablet/phone widths, so the single track stays 500px wide and the right edge
of both chart canvases is clipped by the ``overflow:hidden`` app layout
instead of shrinking with the viewport.

Fix: cap the minimum track at the container width with
``minmax(min(100%, 500px), 1fr)``. Static text assertions only: no DOM, no
rendering, no deep diffs.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HTML = ROOT / "api" / "templates" / "admin" / "dashboard.html"

CHART_GRID_MARKER = (
    '<div class="grid-2" style="display:grid;gap:16px;'
    "grid-template-columns:repeat(auto-fit,minmax("
)


def _chart_grid_style(html: str) -> str:
    start = html.find(CHART_GRID_MARKER)
    assert start != -1, "expected the dashboard metric-tile chart grid"
    end = html.find('">', start)
    assert end != -1, "chart grid style attribute is not closed"
    return html[start:end]


def test_chart_grid_min_track_is_capped_at_container_width():
    style = _chart_grid_style(HTML.read_text(encoding="utf-8"))
    assert "minmax(min(100%, 500px),1fr)" in style, (
        "chart grid minimum track must be capped with min(100%, 500px) so "
        "narrow admin viewports cannot clip the two chart canvases"
    )
    assert "minmax(500px,1fr)" not in style, (
        "a bare 500px minimum track overflows the content area on narrow screens"
    )


def test_chart_grid_still_hosts_both_primary_canvases():
    html = HTML.read_text(encoding="utf-8")
    start = html.find(CHART_GRID_MARKER)
    assert start != -1, "expected the dashboard metric-tile chart grid"
    section = html[start : start + 1200]
    assert 'id="chart-tps"' in section, "TPS canvas missing from chart grid"
    assert 'id="chart-latency"' in section, "latency canvas missing from chart grid"
