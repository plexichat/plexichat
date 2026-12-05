"""Canary regression: indexer host credentials must never reach the log sink.

``MeilisearchIndexer``/``ElasticsearchIndexer`` log the configured host list
verbatim when SSRF validation rejects it. A DSN-style host with an embedded
credential (``http://user:SECRET@host:port``) was written to ``latest.log`` in
cleartext: the AppLogger keyword/key=value sanitizer does not mask userinfo on
a dotted-host-less authority (CWE-532). Drive the real constructors with a
distinctive canary and assert it is absent from the emitted log record.
"""

import logging

import pytest

from src.core.search.exceptions import SearchBackendError
from src.core.search.indexer.elasticsearch import ElasticsearchIndexer
from src.core.search.indexer.meilisearch import MeilisearchIndexer

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "IndexerCanaryPw9f3a2b7"


def _meili(host):
    return MeilisearchIndexer(host=host)


def _es(host):
    return ElasticsearchIndexer(hosts=[host])


@pytest.mark.parametrize(
    "factory,make_host",
    [
        (_meili, lambda c: f"http://meili:{c}@localhost:7700"),
        (_es, lambda c: f"http://es:{c}@localhost:9200"),
    ],
)
def test_indexer_host_credential_absent_from_log_record(caplog, factory, make_host):
    host = make_host(CANARY)
    assert CANARY in host  # non-vacuity: the credential really was supplied

    with caplog.at_level(logging.CRITICAL, logger="AppLogger"):
        with pytest.raises(SearchBackendError):
            factory(host)

    rendered = "\n".join(record.getMessage() for record in caplog.records)
    assert CANARY not in rendered, f"credential reached the log sink: {rendered}"
