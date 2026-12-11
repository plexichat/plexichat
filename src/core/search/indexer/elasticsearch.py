"""
Elasticsearch indexer - Full-text search using Elasticsearch.

Optional backend for production deployments requiring advanced search features.
"""

import json
import urllib.request
import urllib.error
from urllib.parse import urlparse
from typing import List, Dict, Any, Optional

import utils.logger as logger

from .base import BaseIndexer, IndexerConfig, bounded_page, bounded_query
from ..models import (
    IndexedMessage,
    IndexedUser,
    IndexedServer,
    MessageSearchResult,
    UserSearchResult,
    ServerSearchResult,
)
from ..exceptions import SearchIndexError, SearchBackendError
from src.core.security.hardening import HardeningViolation
from src.core.webhooks.url_safety import redact_url
from src.core.telemetry.scrubbing import redact_secrets
from src.utils.outbound import pinned_urlopen


class ElasticsearchIndexer(BaseIndexer):
    """Elasticsearch full-text search indexer."""

    def __init__(
        self,
        hosts: Optional[List[str]] = None,
        index_prefix: str = "plexichat",
        config: Optional[IndexerConfig] = None,
        http_client=None,
    ):
        super().__init__(config)
        candidate_hosts = hosts or ["http://localhost:9200"]
        # SECURITY: same approach as the meilisearch indexer. The
        # configured host string is consumed by urllib with a
        # blanket bandit suppression; the suppression
        # guarantees nothing about the built-in SSRF vector. We
        # validate every configured host against the centralised
        # URLValidator BEFORE accepting the configuration so an
        # attacker cannot redirect ``index_message`` into a private
        # network address.
        #
        # When a caller injects a custom ``http_client`` the urllib
        # path (and its SSRF surface) is never used — ``_request``
        # short-circuits to the injected client — so there is nothing
        # to validate and the host defaults must not abort
        # construction (this is what mock-based unit tests rely on).
        if http_client is None:
            try:
                from src.utils.security import URLValidator

                validator = URLValidator()
                for h in list(candidate_hosts):
                    validator.validate_url_for_request(h)
            except Exception as _es_host_exc:
                import utils.logger as _es_logger
                from src.core.telemetry.scrubbing import redact_secrets

                # SEC-109: each configured host is an operator-supplied URL
                # and can carry ``user:password@`` userinfo or a query token.
                # The shared log filter's keyword/email passes do not redact a
                # password in front of a single-label host (e.g. ``localhost``),
                # so redact every host before the list reaches a log line.
                _es_logger.critical(
                    "Elasticsearch host list %r failed SSRF "
                    "validation; aborting indexer construction: %s",
                    redact_secrets([redact_url(h) for h in candidate_hosts]),
                    redact_secrets(str(_es_host_exc)),
                )
                raise SearchBackendError(
                    f"Elasticsearch host failed SSRF validation: {_es_host_exc}",
                    backend="elasticsearch",
                    original_error=_es_host_exc,
                )
        self._hosts = candidate_hosts
        self._index_prefix = index_prefix
        self._http_client = http_client
        self._initialized = False

        self._message_index = f"{index_prefix}_messages"
        self._user_index = f"{index_prefix}_users"
        self._server_index = f"{index_prefix}_servers"

    def initialize(self) -> bool:
        """Initialize Elasticsearch indices."""
        if self._initialized:
            return True

        try:
            self._create_message_index()
            self._create_user_index()
            self._create_server_index()

            self._initialized = True
            logger.info("Elasticsearch indexer initialized")
            return True

        except Exception as e:
            logger.error(f"Failed to initialize Elasticsearch: {e}")
            raise SearchBackendError(
                f"Failed to initialize Elasticsearch: {e}",
                backend="elasticsearch",
                original_error=e,
            )

    def close(self):
        """Close the indexer."""
        self._initialized = False

    @staticmethod
    def _validate_http_url(url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            # Same class of leak on the exception path: callers log this
            # message, so strip userinfo/query before embedding the URL.
            raise SearchBackendError(
                f"Invalid Elasticsearch URL: {redact_url(url)}",
                backend="elasticsearch",
            )
        return url

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict] = None,
    ) -> Dict[str, Any]:
        """Make HTTP request to Elasticsearch."""
        if self._http_client is None:
            try:
                url = self._validate_http_url(f"{self._hosts[0]}{path}")
                data = json.dumps(body).encode() if body else None
                headers = {"Content-Type": "application/json"}

                with pinned_urlopen(
                    url, timeout=30, method=method, data=data, headers=headers
                ) as response:
                    return json.loads(response.read().decode())

            except urllib.error.HTTPError as e:
                error_body = e.read().decode() if e.fp else ""
                # An upstream error body is attacker-influenced and can echo
                # credentials. Keep the HTTP status for diagnostics and scrub
                # the body before it reaches an exception message (CWE-532).
                raise SearchBackendError(
                    f"Elasticsearch request failed: {e.code} "
                    f"{redact_secrets(error_body)}",
                    backend="elasticsearch",
                    original_error=e,
                )
            except Exception as e:
                # SEC-235: the pinned opener's errors embed the full request
                # URL (e.g. ``invalid port in URL 'http://user:pass@host'``).
                # The sibling construction/invalid-URL paths already route
                # through redact_url/redact_secrets; do the same here so a
                # credential never survives into a logged exception message.
                # The failure reason itself stays readable.
                raise SearchBackendError(
                    f"Elasticsearch request failed: {redact_secrets(str(e))}",
                    backend="elasticsearch",
                    original_error=e,
                )
        else:
            return self._http_client.request(method, path, body)
        # Unreachable: every branch above returns or raises. The terminal raise
        # states that to the type checker instead of leaving an implicit None.
        raise SearchBackendError(
            "Elasticsearch request made no attempt", backend="elasticsearch"
        )

    def _create_message_index(self):
        """Create message index with mappings."""
        mapping = {
            "mappings": {
                "properties": {
                    "message_id": {"type": "keyword"},
                    "content": {"type": "text", "analyzer": "standard"},
                    "author_id": {"type": "keyword"},
                    "author_username": {"type": "text"},
                    "conversation_id": {"type": "keyword"},
                    "server_id": {"type": "keyword"},
                    "channel_id": {"type": "keyword"},
                    "created_at": {"type": "long"},
                    "has_attachments": {"type": "boolean"},
                    "has_embeds": {"type": "boolean"},
                    "has_links": {"type": "boolean"},
                    "mentions": {"type": "keyword"},
                    "is_pinned": {"type": "boolean"},
                }
            },
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
        }

        try:
            self._request("PUT", f"/{self._message_index}", mapping)
        except SearchBackendError as e:
            if "resource_already_exists" not in str(e).lower():
                raise

    def _create_user_index(self):
        """Create user index with mappings."""
        mapping = {
            "mappings": {
                "properties": {
                    "user_id": {"type": "keyword"},
                    "username": {"type": "text", "analyzer": "standard"},
                    "display_name": {"type": "text"},
                    "is_bot": {"type": "boolean"},
                }
            },
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
        }

        try:
            self._request("PUT", f"/{self._user_index}", mapping)
        except SearchBackendError as e:
            if "resource_already_exists" not in str(e).lower():
                raise

    def _create_server_index(self):
        """Create server index with mappings."""
        mapping = {
            "mappings": {
                "properties": {
                    "server_id": {"type": "keyword"},
                    "name": {"type": "text", "analyzer": "standard"},
                    "description": {"type": "text"},
                    "tags": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "member_count": {"type": "integer"},
                    "is_public": {"type": "boolean"},
                }
            },
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
        }

        try:
            self._request("PUT", f"/{self._server_index}", mapping)
        except SearchBackendError as e:
            if "resource_already_exists" not in str(e).lower():
                raise

    def index_message(self, message: IndexedMessage) -> bool:
        """Index a single message."""
        try:
            doc = {
                "message_id": str(message.message_id),
                "content": message.content or "",
                "author_id": str(message.author_id),
                "author_username": message.author_username or "",
                "conversation_id": str(message.conversation_id),
                "server_id": str(message.server_id) if message.server_id else None,
                "channel_id": str(message.channel_id) if message.channel_id else None,
                "created_at": message.created_at,
                "has_attachments": message.has_attachments,
                "has_embeds": message.has_embeds,
                "has_links": message.has_links,
                "mentions": [str(m) for m in message.mentions]
                if message.mentions
                else [],
                "is_pinned": message.is_pinned,
                "attachment_types": message.attachment_types or [],
            }

            self._request(
                "PUT", f"/{self._message_index}/_doc/{message.message_id}", doc
            )
            return True

        except Exception as e:
            logger.error(f"Failed to index message {message.message_id}: {e}")
            raise SearchIndexError(
                f"Failed to index message: {e}", item_id=message.message_id
            )

    def index_messages_batch(self, messages: List[IndexedMessage]) -> int:
        """Index multiple messages using bulk API."""
        if not messages:
            return 0

        try:
            bulk_body = []
            for message in messages:
                bulk_body.append(
                    json.dumps(
                        {
                            "index": {
                                "_index": self._message_index,
                                "_id": str(message.message_id),
                            }
                        }
                    )
                )
                bulk_body.append(
                    json.dumps(
                        {
                            "message_id": str(message.message_id),
                            "content": message.content or "",
                            "author_id": str(message.author_id),
                            "author_username": message.author_username or "",
                            "conversation_id": str(message.conversation_id),
                            "server_id": str(message.server_id)
                            if message.server_id
                            else None,
                            "channel_id": str(message.channel_id)
                            if message.channel_id
                            else None,
                            "created_at": message.created_at,
                            "has_attachments": message.has_attachments,
                            "has_embeds": message.has_embeds,
                            "has_links": message.has_links,
                            "mentions": [str(m) for m in message.mentions]
                            if message.mentions
                            else [],
                            "is_pinned": message.is_pinned,
                            "attachment_types": message.attachment_types or [],
                        }
                    )
                )

            bulk_data = "\n".join(bulk_body) + "\n"

            url = self._validate_http_url(f"{self._hosts[0]}/_bulk")

            result: Dict[str, Any] = {}
            with pinned_urlopen(
                url,
                timeout=60,
                method="POST",
                data=bulk_data.encode(),
                headers={"Content-Type": "application/x-ndjson"},
            ) as response:
                result = json.loads(response.read().decode())

            if result.get("errors"):
                failed = sum(
                    1
                    for item in result.get("items", [])
                    if "error" in item.get("index", {})
                )
                return len(messages) - failed

            return len(messages)

        except Exception as e:
            logger.error(f"Bulk indexing failed: {e}")
            indexed = 0
            for message in messages:
                try:
                    if self.index_message(message):
                        indexed += 1
                except SearchIndexError:
                    continue
            return indexed

    def remove_message(self, message_id: int) -> bool:
        """Remove a message from the index."""
        try:
            self._request("DELETE", f"/{self._message_index}/_doc/{message_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to remove message {message_id}: {e}")
            return False

    def update_message(self, message: IndexedMessage) -> bool:
        """Update an indexed message."""
        return self.index_message(message)

    def _bulk_delete_chunk(self, chunk: List[str]) -> Dict[str, Any]:
        """Send one NDJSON ``_bulk`` delete request for *chunk* ids."""
        bulk_body = (
            "\n".join(
                json.dumps({"delete": {"_index": self._message_index, "_id": mid}})
                for mid in chunk
            )
            + "\n"
        )
        if self._http_client is not None:
            result = self._http_client.request("POST", "/_bulk", bulk_body)
            return result if isinstance(result, dict) else {}
        result: Any = {}
        url = self._validate_http_url(f"{self._hosts[0]}/_bulk")
        with pinned_urlopen(
            url,
            timeout=60,
            method="POST",
            data=bulk_body.encode(),
            headers={"Content-Type": "application/x-ndjson"},
        ) as response:
            result = json.loads(response.read().decode())
        return result if isinstance(result, dict) else {}

    def remove_messages_batch(self, message_ids: List[int]) -> int:
        """Remove many messages with one ``_bulk`` delete per chunk.

        Stale-purge previously fell back to one HTTP DELETE per id for this
        backend (1000 stale rows = 1000 round trips). Send ``delete``
        actions in ``batch_size`` chunks through the bulk API -- the same
        transport ``index_messages_batch`` uses. Chunks whose bulk response
        reports per-item errors, or whose request fails outright, retry
        those ids per-message so a partial failure cannot silently leave
        stale documents indexed.
        """
        ids = [int(mid) for mid in dict.fromkeys(message_ids or []) if mid is not None]
        if not ids:
            return 0
        chunk_size = self._batch_chunk_size()
        removed = 0
        for start in range(0, len(ids), chunk_size):
            chunk = ids[start : start + chunk_size]
            failed: List[int] = []
            try:
                result = self._bulk_delete_chunk([str(mid) for mid in chunk])
                if result.get("errors"):
                    # The bulk ids are this chunk's ids, stringified; turn the
                    # reported failures back into the ids the per-message
                    # fallback takes. A non-numeric id raises here and the
                    # whole chunk retries per-message instead.
                    failed = [
                        int(item.get("delete", {}).get("_id"))
                        for item in result.get("items", [])
                        if "error" in item.get("delete", {})
                    ]
                    if not failed:
                        failed = list(chunk)
                    removed += len(chunk) - len(failed)
                else:
                    removed += len(chunk)
            except Exception as e:
                logger.warning(
                    f"Elasticsearch batch removal failed ({e}); "
                    "falling back to per-message removal"
                )
                failed = list(chunk)
            for mid in failed:
                if self.remove_message(mid):
                    removed += 1
        return removed

    def search_messages(
        self,
        query: str,
        conversation_ids: Optional[List[int]] = None,
        server_ids: Optional[List[int]] = None,
        channel_ids: Optional[List[int]] = None,
        author_ids: Optional[List[int]] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> List[MessageSearchResult]:
        """Search messages using Elasticsearch."""
        try:
            # Indexers are directly callable; never forward unbounded query
            # text or result windows to the backend (mirror the manager and
            # SQLite FTS5 boundary checks).
            limit, offset = bounded_page(limit, offset)
            query = bounded_query(query)
            must: List[Dict[str, Any]] = [{"match": {"content": query}}]

            if conversation_ids:
                must.append(
                    {
                        "terms": {
                            "conversation_id": [
                                str(c) for c in conversation_ids if c is not None
                            ]
                        }
                    }
                )
            if server_ids:
                must.append(
                    {
                        "terms": {
                            "server_id": [str(s) for s in server_ids if s is not None]
                        }
                    }
                )
            if channel_ids:
                must.append(
                    {
                        "terms": {
                            "channel_id": [str(c) for c in channel_ids if c is not None]
                        }
                    }
                )
            if author_ids:
                must.append(
                    {
                        "terms": {
                            "author_id": [str(a) for a in author_ids if a is not None]
                        }
                    }
                )

            search_body = {
                "query": {"bool": {"must": must}},
                "from": offset,
                "size": limit,
                "sort": [{"_score": "desc"}, {"created_at": "desc"}],
            }

            result = self._request(
                "POST", f"/{self._message_index}/_search", search_body
            )

            results = []
            for hit in result.get("hits", {}).get("hits", []):
                source = hit.get("_source", {})
                results.append(
                    MessageSearchResult(
                        id=int(source.get("message_id", 0)),
                        message_id=int(source.get("message_id", 0)),
                        content=source.get("content", ""),
                        author_id=int(source.get("author_id", 0)),
                        author_username=source.get("author_username", ""),
                        conversation_id=int(source.get("conversation_id", 0)),
                        server_id=int(source["server_id"])
                        if source.get("server_id")
                        else None,
                        channel_id=int(source["channel_id"])
                        if source.get("channel_id")
                        else None,
                        created_at=source.get("created_at", 0),
                        has_attachments=source.get("has_attachments", False),
                        has_embeds=source.get("has_embeds", False),
                        has_links=source.get("has_links", False),
                        attachment_types=source.get("attachment_types", []),
                        is_pinned=source.get("is_pinned", False),
                        score=hit.get("_score", 0.0),
                    )
                )

            return results

        except (SearchBackendError, HardeningViolation):
            raise
        except Exception as e:
            logger.error(f"Elasticsearch search failed: {e}")
            raise SearchBackendError(
                f"Elasticsearch message search failed: {e}",
                backend="elasticsearch",
                original_error=e,
            )

    def index_user(self, user: IndexedUser) -> bool:
        """Index a user."""
        try:
            doc = {
                "user_id": str(user.user_id),
                "username": user.username or "",
                "display_name": user.display_name or "",
                "is_bot": user.is_bot,
            }

            self._request("PUT", f"/{self._user_index}/_doc/{user.user_id}", doc)
            return True

        except Exception as e:
            logger.error(f"Failed to index user {user.user_id}: {e}")
            return False

    def remove_user(self, user_id: int) -> bool:
        """Remove a user from the index."""
        try:
            self._request("DELETE", f"/{self._user_index}/_doc/{user_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to remove user {user_id} from Elasticsearch: {e}")
            return False

    def search_users(
        self,
        query: str,
        limit: int = 25,
        offset: int = 0,
    ) -> List[UserSearchResult]:
        """Search users using Elasticsearch."""
        try:
            limit, offset = bounded_page(limit, offset)
            query = bounded_query(query)
            search_body = {
                "query": {
                    "multi_match": {
                        "query": query,
                        "fields": ["username^2", "display_name"],
                    }
                },
                "from": offset,
                "size": limit,
            }

            result = self._request("POST", f"/{self._user_index}/_search", search_body)

            results = []
            for hit in result.get("hits", {}).get("hits", []):
                source = hit.get("_source", {})
                results.append(
                    UserSearchResult(
                        id=int(source.get("user_id", 0)),
                        user_id=int(source.get("user_id", 0)),
                        username=source.get("username", ""),
                        display_name=source.get("display_name") or None,
                        is_bot=source.get("is_bot", False),
                        score=hit.get("_score", 0.0),
                    )
                )

            return results

        except (SearchBackendError, HardeningViolation):
            raise
        except Exception as e:
            logger.error(f"Elasticsearch user search failed: {e}")
            raise SearchBackendError(
                f"Elasticsearch user search failed: {e}",
                backend="elasticsearch",
                original_error=e,
            )

    def index_server(self, server: IndexedServer) -> bool:
        """Index a server."""
        try:
            doc = {
                "server_id": str(server.server_id),
                "name": server.name or "",
                "description": server.description or "",
                "tags": server.tags or [],
                "category": server.category or "",
                "member_count": server.member_count,
                "is_public": server.is_public,
            }

            self._request("PUT", f"/{self._server_index}/_doc/{server.server_id}", doc)
            return True

        except Exception as e:
            logger.error(f"Failed to index server {server.server_id}: {e}")
            return False

    def remove_server(self, server_id: int) -> bool:
        """Remove a server from the index."""
        try:
            self._request("DELETE", f"/{self._server_index}/_doc/{server_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to remove server {server_id} from Elasticsearch: {e}")
            return False

    def search_servers(
        self,
        query: str,
        category: Optional[str] = None,
        public_only: bool = True,
        limit: int = 25,
        offset: int = 0,
    ) -> List[ServerSearchResult]:
        """Search servers using Elasticsearch."""
        try:
            limit, offset = bounded_page(limit, offset)
            query = bounded_query(query)
            must = [
                {
                    "multi_match": {
                        "query": query,
                        "fields": ["name^3", "description", "tags"],
                    }
                }
            ]

            if public_only:
                must.append({"term": {"is_public": True}})
            if category:
                must.append({"term": {"category": category}})

            search_body = {
                "query": {"bool": {"must": must}},
                "from": offset,
                "size": limit,
            }

            result = self._request(
                "POST", f"/{self._server_index}/_search", search_body
            )

            results = []
            for hit in result.get("hits", {}).get("hits", []):
                source = hit.get("_source", {})
                results.append(
                    ServerSearchResult(
                        id=int(source.get("server_id", 0)),
                        server_id=int(source.get("server_id", 0)),
                        name=source.get("name", ""),
                        description=source.get("description") or None,
                        category=source.get("category") or None,
                        categories=[source.get("category")]
                        if source.get("category")
                        else [],
                        tags=source.get("tags", []),
                        member_count=source.get("member_count", 0),
                        score=hit.get("_score", 0.0),
                    )
                )

            return results

        except (SearchBackendError, HardeningViolation):
            raise
        except Exception as e:
            logger.error(f"Elasticsearch server search failed: {e}")
            raise SearchBackendError(
                f"Elasticsearch server search failed: {e}",
                backend="elasticsearch",
                original_error=e,
            )

    def get_stats(self) -> Dict[str, Any]:
        """Get indexer statistics."""
        try:
            msg_stats = self._request("GET", f"/{self._message_index}/_count")
            user_stats = self._request("GET", f"/{self._user_index}/_count")
            server_stats = self._request("GET", f"/{self._server_index}/_count")

            return {
                "backend": "elasticsearch",
                "message_count": msg_stats.get("count", 0),
                "user_count": user_stats.get("count", 0),
                "server_count": server_stats.get("count", 0),
                "healthy": True,
            }

        except Exception as e:
            return {
                "backend": "elasticsearch",
                "healthy": False,
                "error": str(e),
            }
