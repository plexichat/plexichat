"""Batch stale-removal for the HTTP search indexers.

``reindex_all`` purges stale documents through ``remove_messages_batch``.
Postgres already coalesced that into one write per chunk; Meilisearch and
Elasticsearch lacked the method, so the manager fell back to one HTTP
DELETE per stale id. These tests pin the chunked batch contract, the
empty-input no-op, and the per-message fallback on batch failure.
"""

import pytest

from src.core.search.indexer.base import IndexerConfig
from src.core.search.indexer.elasticsearch import ElasticsearchIndexer
from src.core.search.indexer.meilisearch import MeilisearchIndexer


class RecordingMock:
    def __init__(self, fail_batch=False):
        self.requests = []
        self.fail_batch = fail_batch

    def request(self, method, path, body=None):
        self.requests.append({"method": method, "path": path, "body": body})
        if self.fail_batch and ("delete-batch" in path or path == "/_bulk"):
            raise RuntimeError("batch endpoint down")
        return {"taskUid": 1, "errors": False, "items": []}


def _meili(mock):
    return MeilisearchIndexer(http_client=mock, config=IndexerConfig(batch_size=100))


def _es(mock):
    return ElasticsearchIndexer(http_client=mock, config=IndexerConfig(batch_size=100))


@pytest.mark.search
class TestMeilisearchBatchRemoval:
    def test_chunks_into_one_request_per_batch(self):
        mock = RecordingMock()
        indexer = _meili(mock)

        removed = indexer.remove_messages_batch(list(range(1, 251)))

        assert removed == 250
        batch = [r for r in mock.requests if "delete-batch" in r["path"]]
        assert len(batch) == 3  # 100 + 100 + 50, not 250 DELETEs
        assert all(r["method"] == "DELETE" for r in batch)
        assert batch[0]["body"] == [str(i) for i in range(1, 101)]
        assert batch[-1]["body"] == [str(i) for i in range(201, 251)]

    def test_empty_is_noop_and_duplicates_deduped(self):
        mock = RecordingMock()
        indexer = _meili(mock)

        assert indexer.remove_messages_batch([]) == 0
        assert mock.requests == []
        assert indexer.remove_messages_batch([7, 7, 8]) == 2
        assert mock.requests[0]["body"] == ["7", "8"]

    def test_batch_failure_falls_back_per_message(self):
        mock = RecordingMock(fail_batch=True)
        indexer = _meili(mock)

        removed = indexer.remove_messages_batch([1, 2, 3])

        assert removed == 3
        deletes = [
            r
            for r in mock.requests
            if r["method"] == "DELETE"
            and "/documents/" in r["path"]
            and "delete-batch" not in r["path"]
        ]
        assert [r["path"].rsplit("/", 1)[-1] for r in deletes] == ["1", "2", "3"]


@pytest.mark.search
class TestElasticsearchBatchRemoval:
    def test_chunks_into_one_bulk_request_per_batch(self):
        mock = RecordingMock()
        indexer = _es(mock)

        removed = indexer.remove_messages_batch(list(range(1, 251)))

        assert removed == 250
        bulk = [r for r in mock.requests if r["path"] == "/_bulk"]
        assert len(bulk) == 3  # 100 + 100 + 50, not 250 DELETEs
        first_lines = bulk[0]["body"].strip().splitlines()
        assert len(first_lines) == 100
        assert '"delete"' in first_lines[0]
        assert '"_id": "1"' in first_lines[0]

    def test_empty_is_noop_and_duplicates_deduped(self):
        mock = RecordingMock()
        indexer = _es(mock)

        assert indexer.remove_messages_batch([]) == 0
        assert mock.requests == []
        assert indexer.remove_messages_batch([7, 7, 8]) == 2
        assert mock.requests[0]["body"].count("\n") == 2

    def test_batch_failure_falls_back_per_message(self):
        mock = RecordingMock(fail_batch=True)
        indexer = _es(mock)

        removed = indexer.remove_messages_batch([1, 2, 3])

        assert removed == 3
        deletes = [
            r
            for r in mock.requests
            if r["method"] == "DELETE" and "/_doc/" in r["path"]
        ]
        assert [r["path"].rsplit("/", 1)[-1] for r in deletes] == ["1", "2", "3"]

    def test_bulk_item_errors_fall_back_for_failed_ids_only(self):
        class PartialMock(RecordingMock):
            def request(self, method, path, body=None):
                self.requests.append({"method": method, "path": path, "body": body})
                if path == "/_bulk":
                    return {
                        "errors": True,
                        "items": [
                            {"delete": {"_id": "1", "status": 200}},
                            {
                                "delete": {
                                    "_id": "2",
                                    "status": 500,
                                    "error": {"type": "x"},
                                }
                            },
                        ],
                    }
                return {}

        mock = PartialMock()
        indexer = _es(mock)

        assert indexer.remove_messages_batch([1, 2]) == 2
        deletes = [r for r in mock.requests if r["method"] == "DELETE"]
        assert [r["path"].rsplit("/", 1)[-1] for r in deletes] == ["2"]
