from typing import List, Optional, Tuple, cast

from src.core.security.hardening import HardeningViolation, reject_control_characters

from .base import SearchManagerBase, _fail_safe_result_limit
from .result_cache import CACHE_MISS, clear_result_caches, get_result_cache, make_key
from ..exceptions import InvalidQuerySyntaxError, SearchLimitError
from ..models import MessageSearchResult, MessageSearchResultPage

# F6: bound pathological queries BEFORE parsing/execution. A multi-megabyte
# query or a query with thousands of terms burns CPU in the parser and in
# the backend MATCH/ILIKE expression on every request — the result-limit
# never gets a chance to apply.
MAX_QUERY_LENGTH = 256
MAX_QUERY_TERMS = 16


def validate_search_query(query: str, *, has_filters: bool = False) -> None:
    """Reject malformed, oversized, or empty search queries.

    Shared by the message and user search paths so every endpoint answers
    the same 400-class error (F16: previously messages and users disagreed
    on empty-query behavior — one returned empty results, the other fell
    through to a whole-directory LIKE scan).

    An empty text query is still valid when structured filters carry the
    request (mentions_user / has_attachments): filter-only search is a
    real capability, so ``has_filters`` opts out of the empty check only.
    """
    if not isinstance(query, str):
        raise InvalidQuerySyntaxError("Query must be a string")
    if not query.strip():
        if has_filters:
            return
        raise InvalidQuerySyntaxError("Query must not be empty")
    # Control characters have no place in a search needle. Besides forging log
    # lines, a NUL byte survives the parser into the FTS MATCH expression where
    # sqlite3 raises "unterminated string" (OperationalError) — an authenticated
    # caller could turn any search endpoint into a 500 with "%00" in the query.
    # Reject them at the boundary with the shared guard instead.
    try:
        reject_control_characters(query, "search query")
    except HardeningViolation as exc:
        raise InvalidQuerySyntaxError("Query contains control characters") from exc
    if len(query) > MAX_QUERY_LENGTH:
        raise InvalidQuerySyntaxError(
            f"Query exceeds maximum length of {MAX_QUERY_LENGTH} characters"
        )
    if len(query.split()) > MAX_QUERY_TERMS:
        raise InvalidQuerySyntaxError(
            f"Query exceeds maximum of {MAX_QUERY_TERMS} terms"
        )


class MessageSearchMixin(SearchManagerBase):
    def clear_cache(self) -> None:
        # Keep the inherited rate-limit counters reset and also drop the
        # short-TTL result memos (permission/index changes must take effect
        # immediately after an explicit invalidation).
        super().clear_cache()
        clear_result_caches(self)

    def _revalidate_cached_results(
        self, user_id: int, results: List[MessageSearchResult]
    ) -> List[MessageSearchResult]:
        """Re-run the live visibility gate on a warm result page.

        The memo key carries the subject and the resolved readable set, but a
        per-channel permission revocation (a channel override, a role change,
        or a membership removal whose participant-row cleanup lagged) can
        leave that set unchanged while ``messages.read`` is withdrawn. The
        documented contract is that permissions are checked live before a
        cached answer is served, so cached rows go through the same
        per-result gate as a cold page; rows it drops are never written back
        into the memo.

        Hosts that do not compose the access-control mixin keep the previous
        behaviour: ``_verify_results_visible`` is then an unimplemented stub
        that does not return a list, and there is no ACL to re-check.
        """
        verifier = getattr(self, "_verify_results_visible", None)
        if not callable(verifier):
            return results
        verified = verifier(user_id, list(results))
        return verified if isinstance(verified, list) else results

    def search_messages(
        self,
        user_id: int,
        query: str,
        conversation_id: Optional[int] = None,
        server_id: Optional[int] = None,
        channel_id: Optional[int] = None,
        author_id: Optional[int] = None,
        after_timestamp: Optional[int] = None,
        has_attachments: Optional[bool] = None,
        mentions_user: Optional[int] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> List[MessageSearchResult]:
        max_limit = _fail_safe_result_limit(self._config.get("result_limit"))
        if limit > max_limit:
            raise SearchLimitError(
                f"Limit exceeds maximum of {max_limit}",
                max_allowed=max_limit,
                requested=limit,
            )

        validate_search_query(
            query,
            has_filters=(mentions_user is not None or has_attachments is not None),
        )

        self._check_rate_limit(user_id)

        parsed = self._query_parser.parse(query)

        accessible_conversations = self._get_accessible_conversations(
            user_id, conversation_id, server_id, channel_id
        )

        if not accessible_conversations:
            return []

        # Repeated identical searches collapse to one computation for the TTL
        # window. The authz scope carries the subject (user_id) AND the set of
        # conversations they can currently read, so a different user — or the
        # same user after a permission change — can never reuse this entry.
        cache = get_result_cache(self, "messages")
        cache_key = make_key(
            "messages.v1",
            (user_id, tuple(sorted(accessible_conversations))),
            query=query,
            conversation_id=conversation_id,
            server_id=server_id,
            channel_id=channel_id,
            author_id=author_id,
            after_timestamp=after_timestamp,
            has_attachments=has_attachments,
            mentions_user=mentions_user,
            limit=limit,
            offset=offset,
        )
        cached = cache.get(cache_key)
        if cached is not CACHE_MISS:
            # The key captures the readable-conversation set, not every ACL
            # input: re-check the rows against the live gate before serving.
            verified = self._revalidate_cached_results(user_id, cached)
            if len(verified) == len(cached):
                return cached
            # The warm value no longer satisfies the live ACL: evict it so it
            # cannot be served (or stay warm) for the rest of the TTL.
            cache.delete(cache_key)
            return verified

        search_text = parsed.search_text if parsed.search_terms else query

        results = self._indexer.search_messages(
            query=search_text,
            conversation_ids=accessible_conversations,
            server_ids=[server_id] if server_id else None,
            channel_ids=[channel_id] if channel_id else None,
            author_ids=[author_id] if author_id is not None else None,
            limit=limit * 2,
            offset=offset,
        )

        if after_timestamp is not None:
            results = [
                r for r in results if r.created_at and r.created_at > after_timestamp
            ]

        if has_attachments is not None:
            results = [r for r in results if r.has_attachments == has_attachments]

        if mentions_user is not None:
            # Mention needles are invariant across rows: format them once
            # instead of per row in the comprehension below. Unpack them to
            # locals and bind each row's content once (walrus) so a
            # non-matching row -- the common case -- pays neither a second
            # tuple index nor a second ``r.content or ""`` evaluation, the
            # same single-bind shape the structured-filter predicate uses.
            mention_needle, mention_bang_needle = (
                f"<@{mentions_user}>",
                f"<@!{mentions_user}>",
            )
            results = [
                r
                for r in results
                if mention_needle in (content := r.content or "")
                or mention_bang_needle in content
            ]

        # Fold each quoted phrase once for the whole request and thread the
        # tuple (plus the filter stage's per-result content folds) into
        # ranking, instead of folding phrases — and every surviving
        # content — a second time in the ranking stage.
        phrase_lowers = tuple(phrase.lower() for phrase in parsed.exact_phrases)
        content_lowers: dict = {}

        results = self._filter_processor.apply_filters(
            results,
            parsed,
            user_id,
            phrase_lowers=phrase_lowers,
            content_lowers=content_lowers,
        )

        # Re-verify per-result channel/conversation visibility server-side:
        # explicit filters (from:/in:) search globally and must never return
        # messages from private channels the searcher cannot access.
        results = self._verify_results_visible(user_id, results)

        # Rank first, trim to the requested page, THEN enrich. This path
        # over-fetches ``limit*2`` rows to survive post-filters; enrichment
        # resolves display names for every row it sees, while ranking reads
        # none of those fields. Enriching the surplus rows was pure work that
        # ``results[:limit]`` immediately threw away.
        results = self._ranking_engine.rank_message_results(
            results,
            parsed,
            self._get_timestamp(),
            phrase_lowers=phrase_lowers,
            content_lowers=content_lowers,
        )
        final = results[:limit]
        final = self._enrich_message_results(final, user_id)
        cache.put(cache_key, final)
        return final

    def search_messages_page(
        self,
        user_id: int,
        query: str,
        conversation_id: Optional[int] = None,
        server_id: Optional[int] = None,
        channel_id: Optional[int] = None,
        author_id: Optional[int] = None,
        after_timestamp: Optional[int] = None,
        has_attachments: Optional[bool] = None,
        mentions_user: Optional[int] = None,
        limit: int = 25,
        cursor: Optional[str] = None,
    ) -> MessageSearchResultPage:
        max_limit = _fail_safe_result_limit(self._config.get("result_limit"))
        if limit > max_limit:
            raise SearchLimitError(
                f"Limit exceeds maximum of {max_limit}",
                max_allowed=max_limit,
                requested=limit,
            )

        validate_search_query(
            query,
            has_filters=(mentions_user is not None or has_attachments is not None),
        )

        self._check_rate_limit(user_id)

        parsed = self._query_parser.parse(query)
        accessible_conversations = self._get_accessible_conversations(
            user_id, conversation_id, server_id, channel_id
        )

        if not accessible_conversations:
            return MessageSearchResultPage(results=[], next_cursor=None)

        # Same authz-scoped memo for the paged path. A repeated first-page
        # request (cursor=None) otherwise replays the whole multi-page scan.
        cache = get_result_cache(self, "messages_page")
        scope = (user_id, tuple(sorted(accessible_conversations)))
        cache_key = make_key(
            "messages_page.v1",
            scope,
            query=query,
            conversation_id=conversation_id,
            server_id=server_id,
            channel_id=channel_id,
            author_id=author_id,
            after_timestamp=after_timestamp,
            has_attachments=has_attachments,
            mentions_user=mentions_user,
            limit=limit,
            cursor=cursor,
        )
        cached = cache.get(cache_key)
        if cached is not CACHE_MISS:
            # Same live re-check as the offset path: a permission revocation
            # that leaves the readable set unchanged must not be served from
            # the warm page.
            verified = self._revalidate_cached_results(user_id, cached.results)
            if len(verified) == len(cached.results):
                return cached
            cache.delete(cache_key)
            return MessageSearchResultPage(
                results=verified, next_cursor=cached.next_cursor
            )

        search_text = parsed.search_text if parsed.search_terms else query

        # Fetch backend pages of max(limit*2, 50) rows per round-trip.
        # Post-index filters (mentions, attachments, and query filters) can
        # remove rows, so we keep fetching pages until the requested limit
        # is filled or the backend is exhausted; the backend cursor always
        # points past the last fully-examined page so the client never sees
        # duplicates. A hard cap (~500 scanned rows) bounds the work a
        # single page request can trigger; hitting it returns the page with
        # next_cursor=None rather than a cursor that skips unseen rows.
        _MAX_SCANNED_ROWS = 500
        backend_page_size = max(limit * 2, 50)
        # Post-filters can empty a backend page, and every backend page
        # re-runs the whole ranked query from the start: ranking is by far
        # the dominant cost of a search over a large index, so ten 50-row
        # pages cost ten rank passes over the same match set. An
        # offset-paging backend can also name any intermediate boundary
        # cursor (page_cursor_after), so when post-filters may force more
        # than one page the whole bounded scan window is fetched in ONE
        # backend call and replayed below in the exact page-sized chunks
        # the loop used to request: identical rows, order and next_cursor,
        # one rank pass instead of up to ten. Keyset backends (Postgres)
        # return None from page_cursor_after and keep the page walk.
        has_post_filters = bool(
            parsed.filters
            or parsed.exact_phrases
            or mentions_user is not None
            or has_attachments is not None
            or after_timestamp is not None
        )
        scan_window = max(backend_page_size, _MAX_SCANNED_ROWS)
        cursor_after = getattr(self._indexer, "page_cursor_after", None)
        page_cursor_after = cursor_after if callable(cursor_after) else None
        addressable = (
            page_cursor_after is not None
            and page_cursor_after("msg", cursor, 0) is not None
        )
        # The same rank pass is also repeated ACROSS the page requests of one
        # scan: a client paging forward re-asks the backend for the same
        # ranked pages, one request at a time. Memoize each page-sized chunk
        # by its absolute cursor in the shared short-TTL result cache (same
        # authz-scoped key shape as the page memo above, values deep-copied in
        # and out) so a scan that already examined a page replays it without
        # re-ranking the whole match set. ``local_chunks`` keeps the
        # in-request replay working even when the cache is disabled (TTL 0),
        # so one request still costs at most one rank pass per window.
        chunk_cache = None
        chunk_key_base = None
        if addressable:
            chunk_cache = get_result_cache(self, "messages_scan_chunks")
            chunk_key_base = make_key(
                "messages_scan_chunks.v1",
                scope,
                query=query,
                conversation_id=conversation_id,
                server_id=server_id,
                channel_id=channel_id,
                author_id=author_id,
                after_timestamp=after_timestamp,
                has_attachments=has_attachments,
                mentions_user=mentions_user,
                limit=limit,
            )
        chunk_cache_live = chunk_cache is not None and chunk_cache.ttl_seconds > 0
        local_chunks: dict[str, Tuple[List[MessageSearchResult], Optional[str]]] = {}

        def _backend_page(
            page_cursor: Optional[str],
        ) -> Tuple[List[MessageSearchResult], Optional[str]]:
            """Return one page-sized backend chunk at ``page_cursor``.

            Rows, order and continuation cursor are exactly what the plain
            page walk requests at this cursor; only the rank pass is shared
            with the other pages of the same scan window.
            """
            if (
                page_cursor_after is None
                or chunk_cache is None
                or chunk_key_base is None
            ):
                return self._indexer.search_messages_page(
                    query=search_text,
                    conversation_ids=accessible_conversations,
                    server_ids=[server_id] if server_id else None,
                    channel_ids=[channel_id] if channel_id else None,
                    author_ids=[author_id] if author_id is not None else None,
                    limit=backend_page_size,
                    cursor=page_cursor,
                )
            # Only offset-paging backends reach here: their page cursor names
            # an absolute offset, so a synthesized cursor always exists.
            canonical = cast(str, page_cursor_after("msg", page_cursor, 0))
            if canonical in local_chunks:
                return local_chunks[canonical]
            cached = chunk_cache.get((chunk_key_base, canonical))
            if cached is not CACHE_MISS:
                return cast(Tuple[List[MessageSearchResult], Optional[str]], cached)
            # Fetch a whole window when post-filters may force several pages
            # (as before) or when a continuation is likely to be paged
            # through and the memo can serve its later chunks.
            prefetch_window = has_post_filters or (
                chunk_cache_live and page_cursor is not None
            )
            page_results, page_next_cursor = self._indexer.search_messages_page(
                query=search_text,
                conversation_ids=accessible_conversations,
                server_ids=[server_id] if server_id else None,
                channel_ids=[channel_id] if channel_id else None,
                author_ids=[author_id] if author_id is not None else None,
                limit=scan_window if prefetch_window else backend_page_size,
                cursor=page_cursor,
            )
            first: Optional[Tuple[List[MessageSearchResult], Optional[str]]] = None
            for start in range(0, len(page_results), backend_page_size):
                chunk = page_results[start : start + backend_page_size]
                boundary = start + len(chunk)
                chunk_next: Optional[str]
                if boundary >= len(page_results):
                    chunk_next = page_next_cursor
                else:
                    chunk_next = cast(
                        str, page_cursor_after("msg", canonical, boundary)
                    )
                chunk_cursor = cast(str, page_cursor_after("msg", canonical, start))
                value = (chunk, chunk_next)
                local_chunks[chunk_cursor] = value
                chunk_cache.put((chunk_key_base, chunk_cursor), value)
                if start == 0:
                    first = value
            if first is None:
                # Empty page: memoize the exhaustion so a later request at
                # this cursor does not re-rank the match set to learn it.
                local_chunks[canonical] = ([], None)
                chunk_cache.put((chunk_key_base, canonical), ([], None))
                return [], None
            return first

        collected = []
        page_cursor = cursor
        next_cursor = None
        scanned = 0
        # One memo for the whole request: the same channels/conversations recur
        # across backend pages, so resolve their ACL once instead of per page.
        # It is local to this call (and keyed to user_id inside the verifier),
        # so it cannot outlive a permission change or leak across users.
        access_cache = {}
        # One phrase fold for the whole paged scan: the loop below runs the
        # filter + ranking stages per backend page, and the invariant
        # phrase folds (plus each examined result's content fold, keyed by
        # ``id()``) are reused across pages instead of being recomputed
        # per page per stage. The map is bounded by the scan cap below.
        phrase_lowers = tuple(phrase.lower() for phrase in parsed.exact_phrases)
        content_lowers: dict = {}
        # One structured-filter plan cache for the whole paged scan: building
        # a predicate re-folds its value (pinned:/has:), re-folds the alias
        # and re-resolves from:/mentions:/in:, and re-parses before:/after:
        # dates — all invariant across pages of this scan. Threading one
        # dict builds each distinct predicate once; it is local to this
        # call (and keyed by user_id inside the processor), so it cannot
        # outlive a rename or leak across users, and within one scan it
        # also keeps every page on the same resolution.
        filter_plan_cache: dict = {}
        # Mention needles for the mentions_user parameter are likewise
        # invariant across every row of every page: format them once for
        # the scan instead of per row per page.
        mention_needle = f"<@{mentions_user}>" if mentions_user is not None else ""
        mention_bang_needle = (
            f"<@!{mentions_user}>" if mentions_user is not None else ""
        )
        while len(collected) < limit:
            if scanned >= _MAX_SCANNED_ROWS:
                # Scan budget exhausted before filling this page: stop
                # paginating entirely instead of handing back a cursor that
                # would skip the rows we never examined.
                next_cursor = None
                break
            page_results, page_next_cursor = _backend_page(page_cursor)
            if not page_results:
                next_cursor = None
                break

            scanned += len(page_results)

            filtered = page_results
            if after_timestamp is not None:
                filtered = [
                    r
                    for r in filtered
                    if r.created_at and r.created_at > after_timestamp
                ]
            if has_attachments is not None:
                filtered = [r for r in filtered if r.has_attachments == has_attachments]
            if mentions_user is not None:
                # Bind each row's content once (walrus) using the needles
                # formatted once for the scan, as on the offset path above.
                filtered = [
                    r
                    for r in filtered
                    if mention_needle in (content := r.content or "")
                    or mention_bang_needle in content
                ]

            filtered = self._filter_processor.apply_filters(
                filtered,
                parsed,
                user_id,
                phrase_lowers=phrase_lowers,
                content_lowers=content_lowers,
                filter_plan_cache=filter_plan_cache,
            )
            # Per-result visibility re-check (see search_messages), memoized
            # across pages of this one request to avoid repeating the same
            # bulk ACL queries for recurring channel/conversation ids.
            filtered = self._verify_results_visible(user_id, filtered, access_cache)
            filtered = self._ranking_engine.rank_message_results(
                filtered,
                parsed,
                self._get_timestamp(),
                phrase_lowers=phrase_lowers,
                content_lowers=content_lowers,
            )
            # A backend page is deliberately larger than the requested page so
            # post-filters can drop rows. Only rows that can actually land on
            # the returned page are worth enriching: name hydration issues
            # bulk cache/SQL lookups per row and the surplus was discarded by
            # the old ``collected[:limit]`` slice. Ranking runs before this
            # trim (it reorders by score), so the returned rows and their
            # order are unchanged.
            remaining = limit - len(collected)
            if len(filtered) > remaining:
                filtered = filtered[:remaining]
            collected.extend(self._enrich_message_results(filtered, user_id))

            next_cursor = page_next_cursor
            if not page_next_cursor or page_next_cursor == page_cursor:
                break
            page_cursor = page_next_cursor

        final_page = MessageSearchResultPage(
            results=collected[:limit], next_cursor=next_cursor
        )
        cache.put(cache_key, final_page)
        return final_page

    def search_server_messages(
        self,
        user_id: int,
        server_id: int,
        query: str,
        channel_id: Optional[int] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> List[MessageSearchResult]:
        if not self._can_access_server(user_id, server_id):
            return []
        if channel_id is not None and not self._can_access_channel(user_id, channel_id):
            return []
        return self.search_messages(
            user_id,
            query,
            server_id=server_id,
            channel_id=channel_id,
            limit=limit,
            offset=offset,
        )
