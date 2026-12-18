from typing import Any, Dict, List, Optional

import utils.config as config
import utils.logger as logger
from src.core.base import BaseManager

from .. import models as search_models
from ..exceptions import (
    AlreadyListedError,
    CategoryNotFoundError,
    CooldownError,
    MinimumMembersError,
    NotListedError,
    SearchError,
    SearchLimitError,
    SearchRateLimitError,
)
from ..indexer.base import IndexerConfig
from ..indexer import (
    ElasticsearchIndexer,
    MeilisearchIndexer,
    PostgresIndexer,
    SQLiteFTS5Indexer,
)
from ..models import (
    MessageSearchResult,
    ServerSearchResult,
    UserSearchResult,
)
from ..query import FilterProcessor, QueryParser, RankingEngine
from ..discovery import DiscoveryManager

_DEFAULT_RESULT_LIMIT = 100
#: Overflow ceiling for the configurable bound, far above the default
#: above (and 10x the indexer page cap ``MAX_BACKEND_RESULTS``) but far
#: below values that are finite yet effectively unbounded: a
#: ``result_limit`` of ``10**15`` honoured as written made the
#: ``limit > max_limit`` gate at every search entry point a no-op in
#: effect (``max_allowed=10**15``), exactly as ``inf`` would have.
#: Finite values above this ceiling charge the default instead of
#: being honoured. Mirrors the result-cache overflow ceilings in
#: ``src/core/search/manager/result_cache.py``.
_CEILING_RESULT_LIMIT = 10_000


def _fail_safe_result_limit(raw: Any) -> int:
    """Resolve ``search.result_limit`` without crashing or disabling it.

    Mirrors the discovery / per-user fail-safe: an absent / null / empty /
    garbage / bool value charges the sane default (``100``) instead of
    reaching ``limit > max_limit`` raw -- ``None``/str/list raised
    ``TypeError`` on every search entry point. An explicit int is honoured
    as written -- including ``<= 0``, which denies every request (the
    fail-closed operator opt-out) -- while a non-int that parses to
    ``<= 0`` clamps to the default. Bools are garbage here. A value
    above ``_CEILING_RESULT_LIMIT`` (e.g. ``10**15`` or the digit string
    ``"1000000000000000"``) also charges the default: it is ``inf``
    for every practical purpose at the gate and no plausible page size
    approaches it. Values at or below the ceiling are unchanged.
    """
    if type(raw) is int:
        return _DEFAULT_RESULT_LIMIT if raw > _CEILING_RESULT_LIMIT else raw
    try:
        parsed = int(str(raw))
    except (TypeError, ValueError, OverflowError):
        return _DEFAULT_RESULT_LIMIT
    if parsed > _CEILING_RESULT_LIMIT:
        return _DEFAULT_RESULT_LIMIT
    return parsed if parsed > 0 else _DEFAULT_RESULT_LIMIT


class SearchManagerBase(BaseManager):
    models = search_models

    SearchError = SearchError
    SearchLimitError = SearchLimitError
    MinimumMembersError = MinimumMembersError
    CooldownError = CooldownError
    AlreadyListedError = AlreadyListedError
    NotListedError = NotListedError
    CategoryNotFoundError = CategoryNotFoundError
    SearchRateLimitError = SearchRateLimitError

    _messaging: Any
    _servers: Any
    _config: Dict[str, Any]
    _indexer: Any
    _query_parser: QueryParser
    _filter_processor: FilterProcessor
    _ranking_engine: RankingEngine
    _discovery: DiscoveryManager
    _search_rate_window_started_ms: Dict[int, float]
    _search_rate_count: Dict[int, int]

    def _get_manager(self):
        return self

    def __init__(
        self, db, auth_module=None, messaging_module=None, servers_module=None
    ):
        super().__init__(db, auth_module)
        self._messaging = messaging_module
        self._servers = servers_module
        self._config = self._load_config()

        self._indexer = self._create_indexer()
        try:
            self._indexer.initialize()
        except Exception as e:
            logger.warning(
                f"Search indexer initialize failed for {type(self._indexer).__name__}: {e}; falling back to low-resource indexer"
            )
            fallback = self._create_fallback_indexer()
            if fallback is not None and type(fallback) is not type(self._indexer):
                try:
                    fallback.initialize()
                    self._indexer = fallback
                    logger.info(f"Fell back to {type(self._indexer).__name__}")
                except Exception as e2:
                    logger.error(f"Fallback indexer also failed: {e2}")
                    raise
            else:
                raise

        self._query_parser = QueryParser()
        self._filter_processor = FilterProcessor(db, auth_module, servers_module)
        self._ranking_engine = RankingEngine()

        self._discovery = DiscoveryManager(db, servers_module)

        self._search_rate_window_started_ms: Dict[int, float] = {}
        self._search_rate_count: Dict[int, int] = {}

        logger.info(
            f"Search module initialized (backend={self._config.get('backend')} indexer={type(self._indexer).__name__})"
        )

    def _load_config(self) -> Dict[str, Any]:
        defaults = {
            "backend": "sqlite_fts5",
            "batch_size": 100,
            "write_time_indexing": True,
            "result_limit": _DEFAULT_RESULT_LIMIT,
            "elasticsearch": {
                "hosts": ["http://localhost:9200"],
                "index_prefix": "plexichat",
            },
            "meilisearch": {
                "host": "http://localhost:7700",
                "api_key": None,
                "index_prefix": "plexichat",
            },
            "discovery": {
                "min_members_for_listing": 10,
                "bump_cooldown_hours": 4,
                "max_tags": 10,
            },
            "rate_limit_per_minute": 60,
        }

        # A null/garbage ``search`` section must not crash startup or
        # shadow the defaults (mirrors DiscoveryManager._load_config).
        # Null *values* inside the section are resolved fail-safe at each
        # enforcement site by ``_fail_safe_result_limit``.
        search_config = config.get("search", {})
        if not isinstance(search_config, dict):
            search_config = {}
        return {**defaults, **search_config}

    def _create_indexer(self):
        backend = self._config.get("backend", "sqlite_fts5")

        indexer_config = IndexerConfig(
            batch_size=self._config.get("batch_size", 100),
            write_time_indexing=self._config.get("write_time_indexing", True),
            result_limit=_fail_safe_result_limit(self._config.get("result_limit")),
        )

        db_type = getattr(self._db, "type", "sqlite")

        if db_type == "postgres" and backend == "sqlite_fts5":
            logger.info(
                "Postgres database detected, using Postgres search indexer (low-resource)"
            )
            return PostgresIndexer(self._db, indexer_config)

        if backend == "elasticsearch":
            es_config = self._config.get("elasticsearch", {})
            if not isinstance(es_config, dict):
                # A garbage (non-dict) section must not crash construction
                # with ``AttributeError`` on ``.get``; charge the defaults
                # (mirrors the guarded ``search`` section merge above).
                es_config = {}
            try:
                return ElasticsearchIndexer(
                    hosts=es_config.get("hosts", ["http://localhost:9200"]),
                    index_prefix=es_config.get("index_prefix", "plexichat"),
                    config=indexer_config,
                )
            except Exception as e:
                logger.warning(
                    f"Elasticsearch indexer construction failed: {e}; will fallback"
                )
                raise

        if backend == "meilisearch":
            ms_config = self._config.get("meilisearch", {})
            if not isinstance(ms_config, dict):
                # A garbage (non-dict) section must not crash construction
                # with ``AttributeError`` on ``.get``; charge the defaults
                # (mirrors the guarded ``search`` section merge above).
                ms_config = {}
            try:
                return MeilisearchIndexer(
                    host=ms_config.get("host", "http://localhost:7700"),
                    api_key=ms_config.get("api_key"),
                    index_prefix=ms_config.get("index_prefix", "plexichat"),
                    config=indexer_config,
                )
            except Exception as e:
                logger.warning(
                    f"Meilisearch indexer construction failed: {e}; will fallback"
                )
                raise

        # low-resource fallback: postgres FTS if DB is postgres else sqlite FTS5
        if db_type == "postgres":
            return PostgresIndexer(self._db, indexer_config)
        return SQLiteFTS5Indexer(self._db, indexer_config)

    def _create_fallback_indexer(self):
        db_type = getattr(self._db, "type", "sqlite")
        indexer_config = IndexerConfig(
            batch_size=self._config.get("batch_size", 100),
            write_time_indexing=self._config.get("write_time_indexing", True),
            result_limit=_fail_safe_result_limit(self._config.get("result_limit")),
        )
        if db_type == "postgres":
            logger.info("Fallback: using PostgresIndexer (low-resource)")
            return PostgresIndexer(self._db, indexer_config)
        logger.info("Fallback: using SQLiteFTS5Indexer (low-resource)")
        return SQLiteFTS5Indexer(self._db, indexer_config)

    def clear_cache(self):
        self._search_rate_window_started_ms.clear()
        self._search_rate_count.clear()
        # The per-user budget is a shared atomic counter now, so the counters
        # that actually gate searches live in the rate-limit store, not in the
        # two dicts above. Dropping them here keeps the documented contract
        # that clearing the search cache leaves no stale budget behind.
        from src.core.database.cache.rate_limit import reset_rate_limit_prefix

        reset_rate_limit_prefix("search:per_user:")

    def _check_rate_limit(self, user_id: int) -> None: ...

    def _get_accessible_conversations(
        self,
        user_id: int,
        conversation_id: Optional[int] = None,
        server_id: Optional[int] = None,
        channel_id: Optional[int] = None,
    ) -> List[int]: ...

    def _can_access_server(self, user_id: int, server_id: int) -> bool: ...

    def _can_access_conversation(self, user_id: int, conversation_id: int) -> bool: ...

    def _can_access_channel(self, user_id: int, channel_id: int) -> bool: ...

    def _verify_results_visible(
        self,
        user_id: int,
        results: List,
        access_cache: Optional[Dict] = None,
    ) -> List: ...

    def _get_server_member_ids(self, server_id: int) -> set: ...

    def _get_user_server_ids(self, user_id: int) -> set: ...

    def _get_user_servers_map(self, user_ids: List[int]) -> Dict[int, set]: ...

    def _get_user_friend_ids(self, user_id: int) -> set: ...

    def _get_user_friends_map(self, user_ids: List[int]) -> Dict[int, set]: ...

    def _enrich_message_results(
        self,
        results: List[MessageSearchResult],
        user_id: int,
    ) -> List[MessageSearchResult]: ...

    def _enrich_user_results(
        self,
        results: List[UserSearchResult],
        user_id: int,
    ) -> List[UserSearchResult]: ...

    def _enrich_server_results(
        self,
        results: List[ServerSearchResult],
    ) -> List[ServerSearchResult]: ...

    def _get_names(
        self,
        ids: set,
        cache_prefix: str,
        table: str,
        id_col: str,
        name_col: str,
        ttl: int = 300,
    ) -> Dict[int, str]: ...

    def reindex_conversation(
        self, conversation_id: int, force: bool = False
    ) -> int: ...
