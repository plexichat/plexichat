from dataclasses import dataclass
from typing import Optional, List, Dict, Any

from src.core.telemetry.scrubbing import redact_secrets

from .protocol import ApplicationManagerProtocol


# A page of admin bot applications carried two correlated COUNT subqueries --
# one execution per application row. Resolve those counters with a bounded
# bulk aggregate over exactly the page's ids instead. At most this many ids
# are bound per ``IN`` statement so no backend parameter ceiling is tripped.
_BULK_PAGE_ID_CHUNK_SIZE = 500


def _iter_page_id_chunks(ids: List[int]):
    """Yield ``ids`` in bounded slices for ``IN (?, ...)`` binding."""
    for start in range(0, len(ids), _BULK_PAGE_ID_CHUNK_SIZE):
        yield ids[start : start + _BULK_PAGE_ID_CHUNK_SIZE]


# Every admin listing helper in this module clamps its page bound to this
# ceiling. ``limit`` used to reach SQL ``LIMIT ?`` with only an upper bound,
# and SQLite reads ``LIMIT -1`` as *unlimited* -- so
# ``GET /admin/bots/applications?limit=-1`` returned the whole table instead
# of an empty page. Clamping from below fixes that; clamping from above keeps
# a single request from materializing an unbounded result set.
MAX_ADMIN_PAGE_SIZE = 100


# Scalar counters produced by the single batched dashboard feature-stats
# query in ``get_admin_dashboard_feature_stats``. ``report_categories`` is a
# grouped list and is fetched separately.
_BOT_STAT_COLUMNS = (
    "total_applications",
    "total_bots",
    "total_approved",
    "total_pending_requests",
    "total_installations",
    "servers_with_bots",
    "recent_approvals",
    "recent_requests",
)


_FEATURE_COUNT_COLUMNS = (
    "bookmarks",
    "scheduled_messages_pending",
    "forwarded_messages",
    "voice_messages",
    "profiles_with_status",
    "push_tokens",
    "webhook_retries_pending",
    "webhook_retries_retrying",
    "webhook_retries_dead_letter",
    "dm_spam_filters_active",
    "threads_with_slowmode",
)


@dataclass
class AdminBotStats:
    total_applications: int = 0
    total_bots: int = 0
    total_approved: int = 0
    total_pending_requests: int = 0
    total_installations: int = 0
    servers_with_bots: int = 0
    recent_approvals: int = 0
    recent_requests: int = 0


def _present_tables(db: Any, tables) -> Dict[str, bool]:
    """Resolve a set of table-existence flags with at most one metadata read.

    The dashboard's cold build probes a dozen tables across its three
    aggregation helpers. ``Database.table_exists()`` issues one metadata query
    per name, so those probes alone cost a dozen round trips on every recompute
    (the summary TTL is only two seconds). The real Database exposes
    ``existing_tables()``, which resolves the whole set in one ``IN`` query.
    Duck-typed doubles that only implement ``table_exists()`` keep the original
    per-table behaviour, so this is a pure batching change: the same names are
    probed and a missing table still reads as absent.
    """
    names = tuple(tables)
    bulk: Any = getattr(db, "existing_tables", None)
    if callable(bulk):
        try:
            resolved: Any = bulk(names)
            found = set(resolved or ())
            return {name: name in found for name in names}
        except Exception:  # pragma: no cover - fall back to the legacy probe
            pass
    return {name: bool(db.table_exists(name)) for name in names}


class AdminMixin(ApplicationManagerProtocol):
    def _count_rows(self, table: str, where: str = "", params: tuple = ()) -> int:
        if not self._db.table_exists(table):
            return 0
        query = f"SELECT COUNT(*) as count FROM {table}"
        if where:
            query = f"{query} WHERE {where}"
        row = self._db.fetch_one(query, params)
        return int(row["count"]) if row else 0

    def _maybe_count_rows(self, query: str, params: tuple = ()) -> int:
        row = self._db.fetch_one(query, params)
        return int(row["count"]) if row else 0

    def _count_rows_any(
        self, tables: List[str], where: str = "", params: tuple = ()
    ) -> int:
        for table in tables:
            if self._db.table_exists(table):
                return self._count_rows(table, where, params)
        return 0

    def _table_count_query(
        self, table: str, where: str = "", params: tuple = ()
    ) -> int:
        if not self._db.table_exists(table):
            return 0
        return self._maybe_count_rows(
            f"SELECT COUNT(*) as count FROM {table}"
            + (f" WHERE {where}" if where else ""),
            params,
        )

    def get_admin_bot_stats(self) -> Dict[str, int]:
        """Return the eight admin bot counters in one batched read.

        The old implementation issued one COUNT query plus one table-existence
        probe per counter -- sixteen round trips for a single status response.
        Every counter is now projected as a derived-table LEFT JOIN onto a
        one-row seed, so the stats cost one bounded ``fetch_one``. A missing
        table contributes a literal ``0`` column, preserving the old
        partial-schema behaviour exactly.

        Return system-wide bot counters from one aggregate query.

        The cold admin read used to issue eight sequential COUNT queries (each
        preceded by its own table-existence probe). Every counter is now a
        conditional aggregation over its source table, LEFT JOINed onto a
        one-row seed so a missing table still contributes an explicit zero --
        exactly the behaviour the old ``_count_rows`` helpers provided.
        """
        week_ago = int(self._get_timestamp()) - 7 * 24 * 60 * 60 * 1000
        tables = (
            "app_applications",
            "app_approved_bots",
            "app_bot_requests",
            "app_installations",
        )
        present = _present_tables(self._db, tables)

        def _count_via_derived_tables() -> Dict[str, int]:
            """DEV batched fallback: one derived-table join per counter."""
            week_ago = self._get_timestamp() - 7 * 24 * 60 * 60 * 1000
            tables = (
                "app_applications",
                "app_approved_bots",
                "app_bot_requests",
                "app_installations",
            )
            present = {table: self._db.table_exists(table) for table in tables}

            projections: List[str] = []
            joins: List[str] = []
            params: List[int] = []

            def add_count(
                column: str,
                table: str,
                where: str = "",
                where_params: tuple = (),
                expression: str = "COUNT(*)",
            ) -> None:
                if not present.get(table, False):
                    projections.append(f"0 AS {column}")
                    return
                sql = f"SELECT {expression} AS c FROM {table}"
                if where:
                    sql = f"{sql} WHERE {where}"
                    params.extend(where_params)
                joins.append(f"LEFT JOIN ({sql}) AS c_{column} ON 1=1")
                projections.append(f"COALESCE(c_{column}.c, 0) AS {column}")

            add_count("total_applications", "app_applications")
            add_count("total_bots", "app_applications", "bot_id IS NOT NULL")
            add_count("total_approved", "app_approved_bots", "status = 'approved'")
            add_count(
                "total_pending_requests", "app_bot_requests", "status = 'pending'"
            )
            add_count("total_installations", "app_installations")
            add_count(
                "servers_with_bots",
                "app_approved_bots",
                "status = 'approved'",
                expression="COUNT(DISTINCT server_id)",
            )
            add_count(
                "recent_approvals",
                "app_approved_bots",
                "installed_at >= ?",
                (week_ago,),
            )
            add_count(
                "recent_requests",
                "app_bot_requests",
                "created_at >= ?",
                (week_ago,),
            )

            query = (
                "SELECT "
                + ", ".join(projections)
                + " FROM (SELECT 1) AS seed "
                + " ".join(joins)
            )
            row = self._db.fetch_one(query, tuple(params)) or {}
            return {
                column: int(row.get(column) or 0)
                for column in (
                    "total_applications",
                    "total_bots",
                    "total_approved",
                    "total_pending_requests",
                    "total_installations",
                    "servers_with_bots",
                    "recent_approvals",
                    "recent_requests",
                )
            }

        try:
            # (result columns, source subquery, parameters); None source means the
            # table is absent and its columns must read as literal zeros.
            sources = [
                (
                    ["total_applications", "total_bots"],
                    (
                        "SELECT COUNT(*) AS total_applications, "
                        "COALESCE(SUM(CASE WHEN bot_id IS NOT NULL THEN 1 ELSE 0 END), 0) "
                        "AS total_bots FROM app_applications"
                    )
                    if present["app_applications"]
                    else None,
                    (),
                ),
                (
                    ["total_approved", "servers_with_bots", "recent_approvals"],
                    (
                        "SELECT "
                        "COALESCE(SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END), 0) "
                        "AS total_approved, "
                        "COUNT(DISTINCT CASE WHEN status = 'approved' THEN server_id END) "
                        "AS servers_with_bots, "
                        "COALESCE(SUM(CASE WHEN installed_at >= ? THEN 1 ELSE 0 END), 0) "
                        "AS recent_approvals FROM app_approved_bots"
                    )
                    if present["app_approved_bots"]
                    else None,
                    (week_ago,),
                ),
                (
                    ["total_pending_requests", "recent_requests"],
                    (
                        "SELECT "
                        "COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) "
                        "AS total_pending_requests, "
                        "COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0) "
                        "AS recent_requests FROM app_bot_requests"
                    )
                    if present["app_bot_requests"]
                    else None,
                    (week_ago,),
                ),
                (
                    ["total_installations"],
                    "SELECT COUNT(*) AS total_installations FROM app_installations"
                    if present["app_installations"]
                    else None,
                    (),
                ),
            ]

            projections: List[str] = []
            joins: List[str] = []
            params: List[int] = []
            for index, (columns, sql, sql_params) in enumerate(sources):
                if sql is None:
                    projections.extend(f"0 AS {column}" for column in columns)
                    continue
                alias = f"stats_{index}"
                joins.append(f"LEFT JOIN ({sql}) AS {alias} ON 1=1")
                projections.extend(
                    f"COALESCE({alias}.{column}, 0) AS {column}" for column in columns
                )
                params.extend(sql_params)

            query = (
                "SELECT "
                + ", ".join(projections)
                + " FROM (SELECT 1) AS seed "
                + " ".join(joins)
            )
            row = self._db.fetch_one(query, tuple(params)) or {}
            return {column: int(row.get(column) or 0) for column in _BOT_STAT_COLUMNS}
        except Exception:  # pragma: no cover - equivalent batched fallback
            return _count_via_derived_tables()

    def get_admin_dashboard_feature_stats(self) -> Dict[str, Any]:
        """Build the admin dashboard's feature counters.

        The cold dashboard build used to issue one COUNT query (plus a
        table-existence probe) per feature. All of the scalar counters are
        now folded into a single batched query: each count is a derived table
        LEFT JOINed onto a one-row seed, and the three webhook-retry states
        come from one conditional-aggregation pass over the queue table. A
        missing table contributes a literal ``0`` column, so partial schemas
        and the two legacy alias tables still behave exactly as before.
        """
        core_tables = (
            "user_bookmarks",
            "msg_messages",
            "user_profiles",
            "push_tokens",
            "webhook_retry_queue",
            "message_reports",
            "dm_spam_filters",
            "thread_threads",
        )
        # Both core and legacy-alias probes share one metadata read. The
        # "first present wins" alias order is unchanged below.
        legacy_aliases = (
            "msg_scheduled",
            "scheduled_messages",
            "msg_forwarded",
            "forwarded_messages",
        )
        present = _present_tables(self._db, (*core_tables, *legacy_aliases))

        scheduled_table = next(
            (t for t in ("msg_scheduled", "scheduled_messages") if present[t]), None
        )
        forwarded_table = next(
            (t for t in ("msg_forwarded", "forwarded_messages") if present[t]), None
        )

        projections: List[str] = []
        joins: List[str] = []

        def add_count(column: str, table: Optional[str], where: str = "") -> None:
            if table is None:
                projections.append(f"0 AS {column}")
                return
            sql = f"SELECT COUNT(*) AS c FROM {table}"
            if where:
                sql = f"{sql} WHERE {where}"
            joins.append(f"LEFT JOIN ({sql}) AS c_{column} ON 1=1")
            projections.append(f"COALESCE(c_{column}.c, 0) AS {column}")

        add_count("bookmarks", "user_bookmarks" if present["user_bookmarks"] else None)
        add_count("scheduled_messages_pending", scheduled_table, "status = 'pending'")
        add_count("forwarded_messages", forwarded_table)
        add_count(
            "voice_messages",
            "msg_messages" if present["msg_messages"] else None,
            "message_type = 'voice'",
        )
        add_count(
            "profiles_with_status",
            "user_profiles" if present["user_profiles"] else None,
            "custom_status_text IS NOT NULL",
        )
        add_count("push_tokens", "push_tokens" if present["push_tokens"] else None)

        if present["webhook_retry_queue"]:
            joins.append(
                "LEFT JOIN (SELECT "
                "SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending, "
                "SUM(CASE WHEN status = 'retrying' THEN 1 ELSE 0 END) AS retrying, "
                "SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END) AS dead_letter "
                "FROM webhook_retry_queue) AS c_webhook ON 1=1"
            )
            projections.extend(
                (
                    "COALESCE(c_webhook.pending, 0) AS webhook_retries_pending",
                    "COALESCE(c_webhook.retrying, 0) AS webhook_retries_retrying",
                    "COALESCE(c_webhook.dead_letter, 0) AS webhook_retries_dead_letter",
                )
            )
        else:
            projections.extend(
                (
                    "0 AS webhook_retries_pending",
                    "0 AS webhook_retries_retrying",
                    "0 AS webhook_retries_dead_letter",
                )
            )

        add_count(
            "dm_spam_filters_active",
            "dm_spam_filters" if present["dm_spam_filters"] else None,
            "enabled = 1",
        )
        add_count(
            "threads_with_slowmode",
            "thread_threads" if present["thread_threads"] else None,
            "slowmode_interval_ms > 0",
        )

        query = (
            "SELECT "
            + ", ".join(projections)
            + " FROM (SELECT 1) AS seed "
            + " ".join(joins)
        )
        row = self._db.fetch_one(query) or {}
        feature_stats: Dict[str, Any] = {
            column: int(row.get(column) or 0) for column in _FEATURE_COUNT_COLUMNS
        }

        if present["message_reports"]:
            report_rows = self._db.fetch_all(
                "SELECT category, COUNT(*) as count FROM message_reports GROUP BY category ORDER BY count DESC LIMIT 10"
            )
            # SEC-220: these stored report labels reach every admin holding
            # ``metrics.read``; the sibling moderator reads redact the same
            # ``message_reports.category`` column, so scrub it here too.
            feature_stats["report_categories"] = [
                {"category": redact_secrets(r["category"]), "count": r["count"]}
                for r in report_rows
            ]
        else:
            feature_stats["report_categories"] = []
        return feature_stats

    def get_admin_dashboard_counts(self) -> Dict[str, Any]:
        # All three dashboard counters come from the same large ``auth_users``
        # table. Three separate COUNT queries meant three full scans on every
        # cold dashboard build (the response cache is only a 2s window). Fold
        # them into one conditional-aggregation pass so the table is read once;
        # the predicates and semantics are unchanged from the old queries.
        # All three counters read ``auth_users``.  The cold dashboard build
        # used to issue three sequential COUNT queries (each preceded by its
        # own table-existence probe) on this polled path.  Fold them into a
        # single conditional-aggregation pass.  A missing table still yields
        # all-zero counters, matching the previous per-count behaviour.
        if not self._db.table_exists("auth_users"):
            return {
                "total_users": 0,
                "active_users": 0,
                "scheduled_deletions": 0,
                "db_status": "healthy",
            }
        cutoff = int(self._get_timestamp() - 86400000)
        active_cutoff = cutoff
        row = (
            self._db.fetch_one(
                "SELECT COUNT(*) AS total_users, "
                "COALESCE(SUM(CASE WHEN last_login_at > ? THEN 1 ELSE 0 END), 0) AS active_users, "
                "COALESCE(SUM(CASE WHEN deletion_status = 'frozen' THEN 1 ELSE 0 END), 0) AS scheduled_deletions "
                "FROM auth_users",
                (active_cutoff,),
            )
            or {}
        )
        return {
            "total_users": int(row.get("total_users") or 0),
            "active_users": int(row.get("active_users") or 0),
            "scheduled_deletions": int(row.get("scheduled_deletions") or 0),
            "db_status": "healthy",
        }

    def get_admin_bot_applications(
        self, limit: int = 50, offset: int = 0
    ) -> List[Dict[str, Any]]:
        limit = max(0, min(limit, MAX_ADMIN_PAGE_SIZE))
        offset = max(0, offset)

        # The page itself stays one ordered, bounded read: row order and every
        # viewer-facing field are unchanged. Only the two usage counters move
        # out of correlated per-row COUNT subqueries into bounded grouped reads
        # over exactly the ids present on this page.
        rows = self._db.fetch_all(
            """SELECT a.id, a.name, a.owner_id, a.bot_id, a.icon_url, a.created_at
               FROM app_applications a
               ORDER BY a.created_at DESC
               LIMIT ? OFFSET ?""",
            (limit, offset),
        )
        if not rows:
            return []

        page_ids = [int(row["id"]) for row in rows]
        approved_by_id: Dict[int, int] = {}
        pending_by_id: Dict[int, int] = {}

        def _grouped(table: str, status: str) -> Dict[int, int]:
            counts: Dict[int, int] = {}
            for chunk in _iter_page_id_chunks(page_ids):
                placeholders = ", ".join("?" for _ in chunk)
                params = tuple(chunk)
                try:
                    grouped = self._db.fetch_all(
                        f"""SELECT application_id, COUNT(*) AS usage_count
                            FROM {table}
                            WHERE status = ?
                              AND application_id IN ({placeholders})
                            GROUP BY application_id""",
                        (status,) + params,
                    )
                    for aggregate in grouped or []:
                        if isinstance(aggregate, dict):
                            aid = aggregate.get("application_id")
                            value = aggregate.get("usage_count")
                        else:
                            aid = aggregate[0] if len(aggregate) > 0 else None
                            value = aggregate[1] if len(aggregate) > 1 else None
                        if aid is not None:
                            counts[int(aid)] = int(value or 0)
                except Exception:  # pragma: no cover - best-effort enrichment
                    # An unavailable aggregate must never change what the admin
                    # sees: fall back to the original per-id point read.
                    for aid in chunk:
                        try:
                            point = self._db.fetch_one(
                                f"SELECT COUNT(*) AS count FROM {table} "
                                "WHERE application_id = ? AND status = ?",
                                (aid, status),
                            )
                            counts[aid] = int(point["count"]) if point else 0
                        except Exception:
                            counts[aid] = 0
            return counts

        approved_by_id = _grouped("app_approved_bots", "approved")
        pending_by_id = _grouped("app_bot_requests", "pending")

        # Rebuild in the page's original order; counts are keyed by id so a
        # grouped row can never reorder or duplicate an application.
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "owner_id": row["owner_id"],
                "bot_id": (str(row["bot_id"]) if row["bot_id"] is not None else None),
                "icon_url": row["icon_url"],
                "approved_servers": approved_by_id.get(int(row["id"]), 0),
                "pending_requests": pending_by_id.get(int(row["id"]), 0),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def get_admin_bot_requests(
        self,
        status_filter: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        limit = max(0, min(limit, MAX_ADMIN_PAGE_SIZE))
        offset = max(0, offset)

        conditions = []
        params: List[Any] = []
        if status_filter:
            conditions.append("br.status = ?")
            params.append(status_filter)

        where_clause = " WHERE " + " AND ".join(conditions) if conditions else ""
        params.extend([limit, offset])

        rows = self._db.fetch_all(
            f"""SELECT br.id, br.application_id, a.name as app_name, br.server_id,
                      br.requester_id, br.reason, br.status, br.created_at
               FROM app_bot_requests br
               JOIN app_applications a ON br.application_id = a.id{where_clause}
               ORDER BY br.created_at DESC
               LIMIT ? OFFSET ?""",
            tuple(params),
        )
        return [
            {
                "id": row["id"],
                "application_id": row["application_id"],
                "application_name": row["app_name"],
                "server_id": row["server_id"],
                "requester_id": row["requester_id"],
                "reason": row["reason"],
                "status": row["status"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
