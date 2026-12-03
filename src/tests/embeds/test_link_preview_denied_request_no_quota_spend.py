"""Denied or invalid link previews must not spend the shared per-user budget.

``LinkPreviewService.generate_preview`` used to atomically consume the
per-user preview allowance *before* the SSRF/scheme gate. Every blocked URL
therefore spent a unit of the caller's shared (cross-worker) counter: a caller
could exhaust its own allowance with rejects, and a bot token (whose user_id
is its human owner) could drain somebody else's. The spend now follows the
gate while remaining a single atomic conditional upsert and still running
before every cache tier.
"""

from types import SimpleNamespace

import pytest

from src.core.embeds.link_preview import LinkPreviewService, PreviewMetadata

pytestmark = [pytest.mark.embeds, pytest.mark.unit]

USER = 7311
URL = "https://example.com/page"


class _CountingDb:
    """In-process DB double: counts atomic budget spends, performs no I/O."""

    def __init__(self, rowcount=1):
        self.rowcount = rowcount
        self.consume_calls = 0
        self.consume_sql = []

    def execute(self, query, params=None):
        if "DELETE FROM embed_preview_rate_limits" in query:
            return SimpleNamespace(rowcount=0)
        self.consume_calls += 1
        self.consume_sql.append(query)
        return SimpleNamespace(rowcount=self.rowcount)

    def fetch_one(self, query, params=None):
        return None


def _service(db, events):
    svc = LinkPreviewService(db)
    svc._url_validator.validate_url_for_request = lambda url: (
        "example.com",
        "93.184.216.34",
    )
    svc._fetch_with_redirects = lambda url, hostname=None, resolved_ip=None: (
        b"<html></html>",
        URL,
        "text/html",
    )
    svc._parse_metadata = lambda html, final_url: PreviewMetadata(
        url=final_url, title="t"
    )
    svc._get_cached_preview = lambda url: None
    svc._cache_preview = lambda *args, **kwargs: None
    svc._config["proxy_images"] = False

    real_validate, real_consume = svc._validate_url, svc._consume_rate_limit

    def validate(url):
        events.append("validate")
        return real_validate(url)

    def consume(user_id):
        events.append("consume")
        return real_consume(user_id)

    svc._validate_url = validate
    svc._consume_rate_limit = consume
    return svc


def test_ssrf_denial_spends_no_budget():
    db, events = _CountingDb(), []
    svc = _service(db, events)

    def blocked(url):
        raise ValueError("blocked private address")

    svc._url_validator.validate_url_for_request = blocked

    with pytest.raises(ValueError, match="blocked private address"):
        svc.generate_preview(USER, "http://internal.example/")

    assert db.consume_calls == 0
    assert events == ["validate"]


def test_blocked_scheme_denial_spends_no_budget():
    db, events = _CountingDb(), []
    svc = _service(db, events)

    with pytest.raises(ValueError, match="Scheme not allowed"):
        svc.generate_preview(USER, "file:///etc/passwd")

    assert db.consume_calls == 0
    assert events == ["validate"]


def test_accepted_url_spends_once_after_the_gate():
    db, events = _CountingDb(), []
    svc = _service(db, events)

    assert svc.generate_preview(USER, URL).title == "t"
    assert events == ["validate", "consume"]
    assert db.consume_calls == 1
    assert "request_count < ?" in db.consume_sql[0]


def test_cache_hit_still_spends_after_the_gate():
    db, events = _CountingDb(), []
    svc = _service(db, events)
    svc._resolution_cache.put(svc._normalize_url(URL), PreviewMetadata(url=URL), None)

    svc.generate_preview(USER, URL)

    assert events == ["validate", "consume"]
    assert db.consume_calls == 1


def test_exhausted_budget_still_denies_valid_url():
    db, events = _CountingDb(rowcount=0), []
    svc = _service(db, events)

    with pytest.raises(RuntimeError, match="Rate limit exceeded"):
        svc.generate_preview(USER, URL)

    assert events == ["validate", "consume"]
    assert db.consume_calls == 1
