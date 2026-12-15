"""
Filter processor - Apply parsed filters to search results.
"""

import time
from typing import Any, Callable, Dict, List, Optional
from datetime import datetime, timezone

import utils.config as config
from src.core.database.collections import CappedDict
from src.core.security.hardening import HardeningViolation, parse_id
from ..models import ParsedQuery, QueryFilter, FilterType, MessageSearchResult


# A username/channel-name -> id resolution is a database fact, not a pure
# function of its key: a peer worker can rename the user or channel, delete
# it, or free the name for a new row (new snowflake id) at any time. This
# processor is a process-lifetime singleton (held by the search manager), and
# ``_user_cache``/``_channel_cache`` were size-capped ``CappedDict`` instances with no
# expiry, so a warm name->id mapping was served until size eviction -- in
# practice for the life of the process. ``from:<old-name>`` kept resolving to
# the previous owner's id (returning their messages, and missing the new
# owner's), and ``in:#general`` kept resolving to a renamed/deleted channel.
# Bound both caches with the same 30s TTL as the discovery category cache
# (``CategoryManager``): within one window the warm copy is served, past it
# the name is re-resolved against the database, so a peer rename, delete or
# name reuse is observed within one window. Negative results stay uncached
# (a peer-created user/channel is therefore visible immediately), and a
# canonical numeric id simply re-parses on expiry with no database hit.
NAME_CACHE_TTL_SECONDS = 30.0

_NAME_CACHE_MISS = object()

_FILTER_PLAN_MISS = object()


class FilterProcessor:
    """Process and apply search filters to results."""

    def __init__(
        self,
        db=None,
        auth_module=None,
        servers_module=None,
        clock: Optional[Callable[[], float]] = None,
    ):
        self._db = db
        self._auth = auth_module
        self._servers = servers_module
        self._clock = clock or time.monotonic

        # Cache size limit from config
        max_cache = config.get("search.cache_max_items", 1000)

        self._user_cache = CappedDict(max_size=max_cache)
        self._channel_cache = CappedDict(max_size=max_cache)
        # Monotonic deadlines for the name caches above, keyed by the
        # same identifiers. A missing deadline means the entry was
        # seeded by hand (tests pre-populate the dicts directly); such
        # entries keep the historical never-expire behaviour. Entries
        # stored through ``_store_name_cache`` always carry a deadline.
        self._user_cache_expires: Dict[str, float] = {}
        self._channel_cache_expires: Dict[str, float] = {}

    def _lookup_name_cache(self, cache, expires, key) -> Any:
        """Return the live id for ``key``, or ``_NAME_CACHE_MISS``.

        An entry past its TTL deadline is dropped and reported as a
        miss so the caller re-resolves the name against the database:
        a peer rename/delete/name-reuse then replaces the stale id
        (or yields ``None``) instead of being masked indefinitely.
        """
        if key not in cache:
            return _NAME_CACHE_MISS
        deadline = expires.get(key)
        if deadline is None or self._clock() < deadline:
            return cache[key]
        del cache[key]
        expires.pop(key, None)
        return _NAME_CACHE_MISS

    def _store_name_cache(self, cache, expires, key, value):
        """Store ``key -> value`` with a ``NAME_CACHE_TTL_SECONDS`` deadline."""
        cache[key] = value
        expires[key] = self._clock() + NAME_CACHE_TTL_SECONDS
        # ``CappedDict`` evicts silently, so its deadline side-table can
        # outgrow it. Prune dead/orphaned deadlines opportunistically
        # once the side-table is well past the value cap; correctness
        # never depends on this (lookup checks the value cache first
        # and re-stamps on every store).
        cap = 2 * getattr(cache, "max_size", 0)
        # An explicit ``cache_max_items`` of 0 (or a negative cap) disables
        # value caching -- every store evicts immediately -- but must not
        # disable deadline pruning: ``cap`` is then ``<= 0`` and the old
        # ``if cap`` guard skipped pruning forever, so this side-table
        # grew without bound on distinct resolved names.
        if len(expires) > max(cap, 0):
            now = self._clock()
            for stale in [
                k
                for k, deadline in expires.items()
                if deadline <= now or k not in cache
            ]:
                expires.pop(stale, None)

    def apply_filters(
        self,
        results: List[MessageSearchResult],
        parsed_query: ParsedQuery,
        user_id: int,
        phrase_lowers=None,
        content_lowers=None,
        filter_plan_cache=None,
    ) -> List[MessageSearchResult]:
        """
        Apply all filters from parsed query to results.

        Args:
            results: List of search results to filter
            parsed_query: Parsed query with filters
            user_id: ID of user performing search
            filter_plan_cache: Optional per-scan dict caching the built
                predicate per (filter type, value, user_id). The paged
                search path calls this once per backend page with the same
                parsed query, and building a predicate redoes its folds
                and resolutions every page (``value.lower()`` for
                pinned:/has:, the alias fold and name resolution for
                from:/mentions:, the ``strptime`` for before:/after:).
                Threading one dict through the scan builds each distinct
                predicate once instead. Callers that pass no dict keep
                the previous per-call building.
            phrase_lowers: Optional pre-folded exact phrases, parallel to
                ``parsed_query.exact_phrases``. Callers that also rank the
                survivors (the search manager) fold each phrase once and
                pass the tuple here and into the ranking engine instead of
                paying the fold in both stages. A value whose length does
                not match ``exact_phrases`` is ignored and the phrases are
                folded here, so a stale caller-supplied tuple can never
                silently change which phrases are matched.
            content_lowers: Optional dict to fill with
                ``id(result) -> folded content`` for every result examined
                by the exact-phrase pass. The ranking stage reuses those
                folds (keyed by ``id()`` while the result objects are
                alive in the caller's list) instead of re-lowering each
                surviving content a second time.

        Returns:
            Filtered list of results
        """
        if not parsed_query.has_filters and not parsed_query.exact_phrases:
            return results

        filtered = results

        for query_filter in parsed_query.filters:
            filtered = self._apply_single_filter(
                filtered, query_filter, user_id, filter_plan_cache
            )

        # Case-folding a phrase is invariant across every result, and
        # case-folding a result's content is invariant across phrases.
        # Fold each phrase once up front and each content once per result
        # in a single pass, instead of re-lowering surviving contents once
        # per phrase (the previous per-phrase comprehensions). The inner
        # loop breaks on the first missing phrase, so the kept set and
        # its order are identical to the sequential filtering; spelling
        # it as an explicit loop avoids building a generator (and calling
        # ``all()``) for every row, which measured far slower than the
        # loop on the common one-phrase path.
        if parsed_query.exact_phrases:
            if phrase_lowers is None or len(phrase_lowers) != len(
                parsed_query.exact_phrases
            ):
                phrase_lowers = [
                    phrase.lower() for phrase in parsed_query.exact_phrases
                ]
            kept = []
            for result in filtered:
                content_lower = result.content.lower()
                if content_lowers is not None:
                    content_lowers[id(result)] = content_lower
                for phrase_lower in phrase_lowers:
                    if phrase_lower not in content_lower:
                        break
                else:
                    kept.append(result)
            filtered = kept

        return filtered

    def _apply_single_filter(
        self,
        results: List[MessageSearchResult],
        query_filter: QueryFilter,
        user_id: int,
        filter_plan_cache=None,
    ) -> List[MessageSearchResult]:
        """Apply a single filter to results."""
        filter_func = self._get_filter_function(
            query_filter, user_id, filter_plan_cache
        )
        if not filter_func:
            return results

        if query_filter.negated:
            return [r for r in results if not filter_func(r)]
        return [r for r in results if filter_func(r)]

    def _get_filter_function(
        self,
        query_filter: QueryFilter,
        user_id: int,
        filter_plan_cache=None,
    ) -> Optional[Callable[[MessageSearchResult], bool]]:
        """Get the filter function for a filter type.

        With a per-scan ``filter_plan_cache`` the predicate built for a
        (filter type, value, user_id) triple is reused for the rest of
        the scan instead of being rebuilt — folds, resolutions and date
        parses included — on every backend page. ``user_id`` is part of
        the key because from:/mentions: predicates capture the resolved
        caller-relative id (``from:me``), so two callers must never
        share a plan. A cached ``None`` (unbuildable filter) is a hit
        too, via the sentinel.
        """
        if filter_plan_cache is None:
            return self._build_filter_function(query_filter, user_id)
        key = (query_filter.filter_type, query_filter.value, user_id)
        plan = filter_plan_cache.get(key, _FILTER_PLAN_MISS)
        if plan is _FILTER_PLAN_MISS:
            plan = self._build_filter_function(query_filter, user_id)
            filter_plan_cache[key] = plan
        return plan

    def _build_filter_function(
        self,
        query_filter: QueryFilter,
        user_id: int,
    ) -> Optional[Callable[[MessageSearchResult], bool]]:
        """Build the filter function for a filter type (uncached)."""
        filter_type = query_filter.filter_type
        value = query_filter.value

        if filter_type == FilterType.FROM_USER:
            target_user_id = self._resolve_user(value, user_id)
            if target_user_id is None:
                return lambda r: False
            return lambda r, uid=target_user_id: r.author_id == uid

        if filter_type == FilterType.IN_CHANNEL:
            target_channel_id = self._resolve_channel(value)
            if target_channel_id is None:
                return lambda r: False
            return lambda r, cid=target_channel_id: r.channel_id == cid

        if filter_type == FilterType.BEFORE_DATE:
            timestamp = self._date_to_timestamp(value)
            if timestamp is None:
                return None
            return lambda r, ts=timestamp: r.created_at < ts

        if filter_type == FilterType.AFTER_DATE:
            timestamp = self._date_to_timestamp(value)
            if timestamp is None:
                return None
            return lambda r, ts=timestamp: r.created_at > ts

        if filter_type == FilterType.HAS_ATTACHMENT:
            return self._get_has_filter(value)

        if filter_type == FilterType.MENTIONS_USER:
            target_user_id = self._resolve_user(value, user_id)
            if target_user_id is None:
                return lambda r: False
            # The mention needles are invariant per predicate: build them
            # once here (the plan cache then reuses this predicate across
            # pages) instead of formatting both f-strings and re-entering
            # ``_check_mentions`` on every row. Bind them as separate
            # default-arg locals (not a tuple) so a non-matching row --
            # the common case -- pays neither subscript per row, the
            # same unpacked shape the manager mention filters use.
            mention_needle = f"<@{target_user_id}>"
            mention_bang_needle = f"<@!{target_user_id}>"

            def _mentions(r, needle=mention_needle, bang_needle=mention_bang_needle):
                content = r.content or ""
                return needle in content or bang_needle in content

            return _mentions

        if filter_type == FilterType.PINNED:
            is_pinned = value.lower() == "true"
            return lambda r, p=is_pinned: r.is_pinned == p

        if filter_type == FilterType.HAS_REACTION:
            emoji = value.strip()
            return lambda r, e=emoji: e in (r.reactions or [])

        return None

    def _get_has_filter(self, value: str) -> Callable[[MessageSearchResult], bool]:
        """Get filter function for has: filter."""
        value_lower = value.lower()

        if value_lower in ("attachment", "file"):
            return lambda r: r.has_attachments

        if value_lower == "link":
            # Inline the link needles here (the last structured-filter
            # predicate still re-entering a helper per row, like
            # mentions: did before ``_check_mentions`` was inlined): a
            # non-matching row -- the common case -- pays no
            # ``self._has_link`` attribute lookup or call frame, and
            # binds ``r.content`` once. The needles are literals, so
            # inlining them directly measured faster than binding them
            # as default-arg locals. ``_has_link`` itself is kept for
            # direct callers.
            def _has_link_pred(r):
                content = r.content or ""
                return "http://" in content or "https://" in content

            return _has_link_pred

        if value_lower == "image":
            return lambda r: "image" in (r.attachment_types or [])

        if value_lower == "video":
            return lambda r: "video" in (r.attachment_types or [])

        if value_lower == "audio":
            return lambda r: "audio" in (r.attachment_types or [])

        if value_lower == "embed":
            return lambda r: r.has_embeds

        return lambda r: r.has_attachments

    def _resolve_user(
        self, identifier: str, caller_id: Optional[int] = None
    ) -> Optional[int]:
        """Resolve username or user ID to user ID.

        The ``me`` alias (also ``@me``, case-insensitive) resolves to the
        calling user's own ID so advertised filters such as ``from:me`` and
        ``mentions:me`` work.  Alias resolution happens BEFORE the shared
        cache lookup because this processor instance is shared across all
        callers and the alias is caller-dependent.
        """
        if identifier is None:
            return None

        alias = identifier.strip().lstrip("@").lower()
        if alias == "me":
            return caller_id

        cached_user_id: Optional[int] = self._lookup_name_cache(
            self._user_cache, self._user_cache_expires, identifier
        )
        if cached_user_id is not _NAME_CACHE_MISS:
            return cached_user_id

        # Numeric identifiers must pass the same ASCII-only, snowflake-bounded
        # gate as every other id in the API. A bare ``int()`` accepted Unicode
        # decimal homoglyphs (``"٤٢"``), PEP 515 separators (``"1_0"``),
        # negatives and values past 2**63-1, so a single filter token could be
        # read as a different id by this processor than by the storage/client
        # layers that use the shared parser. Rejected tokens fall through to
        # the (parameterised) username lookup below.
        try:
            user_id = parse_id(identifier, "user_id")
        except HardeningViolation:
            pass
        else:
            self._store_name_cache(
                self._user_cache, self._user_cache_expires, identifier, user_id
            )
            return user_id

        if self._db:
            row = self._db.fetch_one(
                "SELECT id FROM auth_users WHERE username = ? COLLATE NOCASE",
                (identifier,),
            )
            if row:
                # Re-parse the stored id through the canonical gate: the row
                # value is untyped here, and every id this processor returns
                # must honour the same ASCII/snowflake boundary as the filter
                # token it was resolved from.
                resolved_user_id = parse_id(str(row["id"]), "user_id")
                self._store_name_cache(
                    self._user_cache,
                    self._user_cache_expires,
                    identifier,
                    resolved_user_id,
                )
                return resolved_user_id

        return None

    def _resolve_channel(self, identifier: str) -> Optional[int]:
        """Resolve channel name or ID to channel ID.

        A leading ``#`` (as advertised by the client hint ``in:#channel``)
        is stripped before lookup because channels are stored without it.
        """
        if identifier is None:
            return None

        identifier = identifier.strip()
        if identifier.startswith("#"):
            identifier = identifier[1:]

        if not identifier:
            return None

        cached_channel_id: Optional[int] = self._lookup_name_cache(
            self._channel_cache, self._channel_cache_expires, identifier
        )
        if cached_channel_id is not _NAME_CACHE_MISS:
            return cached_channel_id

        # Same canonical id boundary as _resolve_user.
        try:
            channel_id = parse_id(identifier, "channel_id")
        except HardeningViolation:
            pass
        else:
            self._store_name_cache(
                self._channel_cache, self._channel_cache_expires, identifier, channel_id
            )
            return channel_id

        if self._db:
            row = self._db.fetch_one(
                "SELECT id FROM srv_channels WHERE name = ? COLLATE NOCASE",
                (identifier,),
            )
            if row:
                resolved_channel_id = parse_id(str(row["id"]), "channel_id")
                self._store_name_cache(
                    self._channel_cache,
                    self._channel_cache_expires,
                    identifier,
                    resolved_channel_id,
                )
                return resolved_channel_id

        return None

    def _date_to_timestamp(self, date_str: str) -> Optional[int]:
        """Convert a ``YYYY-MM-DD`` date to UTC epoch milliseconds.

        ``created_at`` is stored as UTC milliseconds, so the date boundary
        must be UTC midnight. Parsing the naive value and calling
        ``.timestamp()`` resolved it in the SERVER's local zone, making a
        ``before:``/``after:`` filter include or drop messages depending on
        the host's TZ.
        """
        try:
            dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            return None

    def _has_link(self, content: str) -> bool:
        """Check if content contains a link."""
        if not content:
            return False
        return "http://" in content or "https://" in content

    def _has_image(self, result: MessageSearchResult) -> bool:
        """Check if message has image attachment."""
        return "image" in (result.attachment_types or [])

    def _has_video(self, result: MessageSearchResult) -> bool:
        """Check if message has video attachment."""
        return "video" in (result.attachment_types or [])

    def _has_audio(self, result: MessageSearchResult) -> bool:
        """Check if message has audio attachment."""
        return "audio" in (result.attachment_types or [])

    def _has_embed(self, result: MessageSearchResult) -> bool:
        """Check if message has embed."""
        return bool(result.has_embeds)

    def _check_mentions(self, result: MessageSearchResult, user_id: int) -> bool:
        """Check if message mentions a user."""
        content = result.content or ""
        return f"<@{user_id}>" in content or f"<@!{user_id}>" in content


def apply_filters(
    results: List[MessageSearchResult],
    parsed_query: ParsedQuery,
    user_id: int,
    db=None,
    auth_module=None,
    servers_module=None,
    phrase_lowers=None,
    content_lowers=None,
    filter_plan_cache=None,
) -> List[MessageSearchResult]:
    """
    Apply filters to search results.

    Convenience function using FilterProcessor. ``phrase_lowers`` /
    ``content_lowers`` / ``filter_plan_cache`` are forwarded verbatim
    (see ``FilterProcessor.apply_filters``).
    """
    processor = FilterProcessor(db, auth_module, servers_module)
    return processor.apply_filters(
        results,
        parsed_query,
        user_id,
        phrase_lowers=phrase_lowers,
        content_lowers=content_lowers,
        filter_plan_cache=filter_plan_cache,
    )
