"""
DSAR Data Collector - Thin Orchestrator

Composes domain-specific collectors to assemble complete user data exports
for GDPR Article 20 Right to Data Portability compliance.
"""

from src.core.security.hardening import require_identifier

import json
import time
from typing import Any, Dict, Iterator, Tuple

import utils.logger as logger

from .config import legally_required_pii_fields
from .privacy import (
    ENVELOPE_KEYS,
    ExportIncompleteError,
    ExportScopeViolation,
    _canonical_subject_id,
    export_record_counts,
    redact_internal_fields,
    scrub_third_party_pii,
    verify_export_scope,
)
from . import security
from .security import bound_export_data

from .collectors import (
    ApplicationsCollector,
    AutomodCollector,
    ContentCollector,
    FeedbackCollector,
    FeaturesCollector,
    IdentityCollector,
    MessagesCollector,
    MediaCollector,
    NotificationsCollector,
    OAuthCollector,
    PollsCollector,
    PresenceCollector,
    ProfileCollector,
    RelationshipsCollector,
    ReportsCollector,
    SearchCollector,
    ServersCollector,
    SessionsCollector,
    SoundboardCollector,
    StickersCollector,
    SuiteCollector,
    VoiceCollector,
)


# Single source for the LIKE-needle helpers: the voice collector owns the
# participant filter, and count_records must agree with it exactly.
from .collectors.voice import (  # noqa: E402
    _escape_like_literal,
    _normalise_subject_id,
    _same_subject,
)


class DataCollector:
    """
    Orchestrates all domain collectors for DSAR exports.

    Maintains the same public API as the original monolithic collector.
    """

    def __init__(self, db, config=None):
        # ``config`` is an optional resolved DSAR config snapshot (see
        # get_dsar_config). Generation callers resolve it once and pass it down
        # so the privacy scrubber does not re-read/re-merge the config tree.
        self._db = db
        self._config = config
        self._collectors = {
            "identity": IdentityCollector(db),
            "sessions": SessionsCollector(db),
            "profile": ProfileCollector(db),
            "messages": MessagesCollector(db),
            "relationships": RelationshipsCollector(db),
            "servers": ServersCollector(db),
            "content": ContentCollector(db),
            "notifications": NotificationsCollector(db),
            "oauth": OAuthCollector(db),
            "applications": ApplicationsCollector(db),
            "reports": ReportsCollector(db),
            "feedback": FeedbackCollector(db),
            "search": SearchCollector(db),
            "features": FeaturesCollector(db),
            "polls": PollsCollector(db),
            "voice": VoiceCollector(db),
            "automod": AutomodCollector(db),
            "presence": PresenceCollector(db),
            "stickers": StickersCollector(db),
            "soundboard": SoundboardCollector(db),
            "media": MediaCollector(db),
            "suite": SuiteCollector(db),
        }

    def iter_raw_categories(self, user_id: int) -> Iterator[Tuple[str, Any]]:
        """Yield the export payload one top-level entry at a time.

        Entries come in the same order ``collect_all`` inserts them:
        ``exported_at``/``user_id``/``export_version``, every collector
        category, then ``export_metadata`` only when a category reported an
        error. The post-collection privacy gates are deliberately NOT applied
        here: ``finalize_export`` does them over the whole payload (identical
        output to the old collector) while ``iter_finalized_categories`` does
        them per category for a streamed export.

        A collector subclass whose ``collect_all`` was replaced (test
        doubles, custom collectors) keeps its historical semantics: this
        iterator delegates to it so overrides still take effect.
        """
        if type(self).collect_all is not _ORIGINAL_COLLECT_ALL:
            payload = self.collect_all(user_id)
            if isinstance(payload, dict):
                yield from payload.items()
            return

        # Canonicalise the caller-side subject once, before any collector
        # binds it: collectors pass it raw to ``WHERE <owner> = ?``, where
        # ``True`` aliases user 1 on SQLite and a float/text encoding only
        # matches by driver affinity. Int-like encodings (``int``,
        # integral ``float``, ASCII digit ``str``) become ``int`` so the
        # envelope, every collector query, and the scope gate agree; a
        # bool, non-integral float (never truncated), empty or non-ASCII
        # subject fails closed here instead of collecting user 1's rows
        # in memory for the post-filter gate to reject afterwards.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            raise ExportScopeViolation(
                f"export subject id={user_id!r} is not a valid subject identifier"
            )
        user_id = subject_id
        yield "exported_at", int(time.time())
        yield "user_id", user_id
        yield "export_version", "1.0"

        items = list(self._collectors.items())
        if not items:
            return

        warnings: list = []
        # Run collectors on the calling thread, reusing its already-open
        # database connection. The previous per-export ThreadPoolExecutor
        # handed every worker its own connection; opening a SQLite connection
        # parses the whole schema, so eight fresh workers dominated generation
        # latency (measured: collect_all ~8x slower with a fresh 8-thread pool
        # than sequentially on the warm connection). Collection is read-only,
        # so sequential execution produces the identical payload - now with a
        # deterministic category order - and keeps the same per-collector
        # error/warning semantics below.
        for name, collector in items:
            try:
                payload = collector.collect(user_id)
            except Exception as e:
                collector.record_error(str(e))
                payload = {}
            if collector.consume_truncation():
                warnings.append(
                    f"{name}: category exceeded the "
                    f"{security.MAX_EXPORT_ROWS_PER_CATEGORY}-row export cap"
                )
            if getattr(collector, "collection_errors", None):
                for err in collector.collection_errors:
                    warnings.append(f"{name}: {err}")
                collector.collection_errors.clear()
            yield name, payload

        # Surface incomplete-export warnings in the export metadata so a
        # compliance artifact with missing categories is never presented
        # as complete.
        if warnings:
            logger.error(
                f"DSAR export for user {user_id} is INCOMPLETE: "
                f"{len(warnings)} category collection error(s)"
            )
            yield (
                "export_metadata",
                {
                    "complete": False,
                    "warnings": warnings,
                },
            )

    def finalize_export(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Apply the whole-payload privacy gates to a raw export payload.

        This is the legacy (and, for small exports, still authoritative)
        pipeline: scope verification over every category at once, then
        third-party PII scrubbing (which can propagate a redaction token found
        in one category to free text in another), then the internal-field
        denylist.
        """
        user_id = raw.get("user_id")
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            raise ExportScopeViolation(
                f"export subject id={user_id!r} is not a valid subject identifier"
            )

        # SECURITY: never hand back a payload that carries another data
        # subject's rows. A collector that lost its ownership predicate is a
        # cross-user PII breach; fail before any bytes are serialized.
        verify_export_scope(raw, subject_id)

        # Recursively redact third-party identifiers (friend/reporter
        # usernames and emails) introduced by relationship-style collectors.
        # An operator may opt a field back in when disclosure is legally
        # required; the default is always to scrub. Reuse the caller's config
        # snapshot when one was supplied; otherwise keep the zero-argument
        # call (also preserves callers/tests that patch this helper).
        legally_required = (
            legally_required_pii_fields(self._config)
            if self._config is not None
            else legally_required_pii_fields()
        )
        scrubbed = scrub_third_party_pii(raw, legally_required=legally_required)
        # Final fail-closed gate: a collector that projects ``SELECT *`` must
        # never smuggle a secret hash, token, or server storage path into the
        # artifact. Applies to every category (and both generation paths —
        # manual admin and harvester — which share this orchestrator).
        return redact_internal_fields(scrubbed)

    def iter_finalized_categories(
        self, raw_entries: Iterator[Tuple[str, Any]], user_id: int
    ) -> Iterator[Tuple[str, Any]]:
        """Apply the privacy gates to ``raw_entries`` one category at a time.

        Used by the streaming export path: the full payload never exists at
        once, so each category is scope-checked, row-capped and scrubbed as it
        arrives. The cross-category inline-PII propagation of
        ``finalize_export`` is not possible without the whole payload; the
        per-category scrub still removes every third-party field and every
        token that appears inside the same category.

        Raises:
            ExportScopeViolation: a category carries another subject's row.
            ExportIncompleteError: collection was partial or a category hit
                the hard row cap, so no artifact may be written.
        """
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            raise ExportScopeViolation(
                f"export subject id={user_id!r} is not a valid subject identifier"
            )
        legally_required = (
            legally_required_pii_fields(self._config)
            if self._config is not None
            else legally_required_pii_fields()
        )
        for key, value in raw_entries:
            if key in ENVELOPE_KEYS:
                if (
                    key == "export_metadata"
                    and isinstance(value, dict)
                    and value.get("complete") is False
                ):
                    warnings = value.get("warnings", [])
                    raise ExportIncompleteError(
                        "DSAR collection was incomplete; refusing to generate "
                        "export: " + "; ".join(str(w) for w in warnings)
                    )
                yield key, value
                continue
            verify_export_scope({"user_id": subject_id, key: value}, subject_id)
            if bound_export_data(
                {key: value}, max_rows=security.MAX_EXPORT_ROWS_PER_CATEGORY
            ):
                raise ExportIncompleteError(
                    f"DSAR export category {key!r} exceeded the hard "
                    f"{security.MAX_EXPORT_ROWS_PER_CATEGORY}-row cap; artifact withheld"
                )
            yield (
                key,
                redact_internal_fields(
                    scrub_third_party_pii(value, legally_required=legally_required)
                ),
            )

    def collect_all(self, user_id: int) -> Dict[str, Any]:
        """
        Collect all user data organized by category.

        Returns a dictionary with all categories populated.
        """
        return self.finalize_export(dict(self.iter_raw_categories(user_id)))

    def export_category_names(self) -> list:
        """Top-level keys of a successful export, in payload order.

        The ZIP manifest lists ``data.keys()``; a streamed export writer
        cannot know the keys after the fact, so it takes this ordered hint.
        ``export_metadata`` is intentionally absent: it only appears on an
        incomplete export, which is never written as an artifact.
        """
        return ["exported_at", "user_id", "export_version", *self._collectors]

    def count_records(self, user_id: int) -> Dict[str, int]:
        """
        Count records per table/category for preview purposes.

        Maintains the original counting logic for DSAR preview accuracy.
        """
        # Canonicalise the caller-side subject before any ``= ?`` binding,
        # mirroring ``collect_all``: without this ``count_records(True)``
        # returned user 1's counts on SQLite (``WHERE user_id = True``
        # matches user 1 in every table, and the voice needle matched a
        # JSON ``[true]`` participant), and a ``"5"``/``5.0`` subject only
        # matched int columns by driver affinity. Non-canonical
        # *non-string* subjects (bool, non-integral float -- never
        # truncated --, ``None``) have no identity and count nothing,
        # with no query issued. Non-numeric *strings* keep their legacy
        # literal-needle semantics for the voice filter (``"_"``/``"%"``
        # escape tests; ``""`` short-circuits there and matches no row
        # in the ``= ?`` tables).
        canonical_subject_id = _canonical_subject_id(user_id)
        if canonical_subject_id is not None:
            user_id = canonical_subject_id
        elif not isinstance(user_id, str):
            return {"voice_voice_calls": 0}
        counts = {}
        tables = [
            ("auth_users", "identity"),
            ("auth_sessions", "sessions"),
            ("auth_devices", "sessions"),
            ("auth_known_ips", "sessions"),
            ("user_profiles", "profile"),
            ("user_settings", "profile"),
            ("msg_content_filters", "profile"),
            ("msg_user_settings", "profile"),
            ("pres_custom_status", "profile"),
            ("pres_activity", "profile"),
            ("msg_messages", "messages"),
            ("msg_participants", "messages"),
            ("msg_conversations", "messages"),
            ("msg_forwarded", "messages"),
            ("msg_scheduled", "messages"),
            ("msg_edit_history", "messages"),
            ("user_bookmarks", "messages"),
            ("user_reminders", "messages"),
            ("rel_friends", "relationships"),
            ("rel_friend_requests", "relationships"),
            ("rel_blocked", "relationships"),
            ("srv_members", "servers"),
            ("srv_onboarding_progress", "servers"),
            ("msg_pinned", "content"),
            ("react_reactions", "content"),
            ("msg_attachments", "content"),
            ("notif_notifications", "notifications"),
            ("notif_unread", "notifications"),
            ("notif_settings", "notifications"),
            ("notif_channel_overrides", "notifications"),
            ("auth_external_accounts", "oauth"),
            ("app_applications", "applications"),
            ("app_installations", "applications"),
            ("app_oauth_tokens", "applications"),
            ("message_reports", "reports"),
            ("user_reports", "reports"),
            ("feedback", "feedback"),
            ("search_history", "search"),
            ("saved_searches", "search"),
            ("user_features", "features"),
            ("user_feature_usage", "features"),
            ("user_features_audit", "features"),
            ("poll_votes", "polls"),
            ("poll_polls", "polls"),
            ("voice_states", "voice"),
            ("automod_violations", "automod"),
            ("automod_reputation", "automod"),
            ("automod_exemptions", "automod"),
            ("pres_presence", "presence"),
            ("pres_typing", "presence"),
            ("sticker_usage", "stickers"),
            ("soundboard_usage", "soundboard"),
            ("media_files", "media"),
            ("user_avatars", "media"),
            ("auth_api_access_tokens", "media"),
        ]

        for table, category in tables:
            try:
                # Most tables key the user on ``user_id``; a handful use a
                # different ownership/actor column and must be mapped
                # explicitly or the COUNT query fails (and is silently
                # swallowed), under-reporting the user's data.
                key_column = {
                    "auth_users": "id",
                    "msg_conversations": "owner_id",
                    "msg_messages": "author_id",
                    "msg_scheduled": "author_id",
                    "msg_pinned": "pinned_by",
                    "msg_forwarded": "original_author_id",
                }.get(table, "user_id")
                result = self._db.fetch_one(
                    f"SELECT COUNT(*) as count FROM {require_identifier(table, 'table name')} WHERE {key_column} = ?",
                    (user_id,),
                )
                if result:
                    key = f"{category}_{table}"
                    counts[key] = (
                        result.get("count", 0)
                        if isinstance(result, dict)
                        else result[0]
                    )
            except Exception as e:
                import utils.logger as logger

                logger.debug(f"Could not count {table}: {e}")

        # Suite tables use ownership, actor, or subject columns rather than a
        # uniform user_id column. Keep their preview counts explicit and
        # schema-tolerant, matching SuiteCollector's export semantics.
        suite_count_queries = {
            "stash_items": ("owner_id = ?", (user_id,)),
            "stash_collections": ("owner_id = ?", (user_id,)),
            "stash_versions": ("created_by = ?", (user_id,)),
            "stash_grants": (
                "created_by = ? OR (subject_type = 'user' AND subject_id = ?)",
                (user_id, str(user_id)),
            ),
            "stash_download_tickets": ("subject_id = ?", (user_id,)),
            "sum_workbooks": ("owner_id = ?", (user_id,)),
            "sum_grants": ("created_by = ? OR subject_id = ?", (user_id, user_id)),
            "sum_range_permissions": (
                "workbook_id IN (SELECT id FROM sum_workbooks WHERE owner_id = ?)",
                (user_id,),
            ),
            "sum_snapshots": (
                "created_by = ? OR workbook_id IN (SELECT id FROM sum_workbooks WHERE owner_id = ?)",
                (user_id, user_id),
            ),
            "suite_audit_log": ("actor_id = ?", (user_id,)),
        }
        for table, (where, params) in suite_count_queries.items():
            try:
                row = self._db.fetch_one(
                    f"SELECT COUNT(*) AS count FROM {require_identifier(table, 'table name')} WHERE {where}",
                    params,
                )
                if row:
                    counts[f"suite_{table}"] = int(row.get("count", 0))
            except Exception as e:
                import utils.logger as logger

                logger.debug(f"Could not count {table}: {e}")

        # Special tables not keyed on user_id
        try:
            result = self._db.fetch_one(
                "SELECT COUNT(*) as count FROM artifacts WHERE author_id = ?",
                (user_id,),
            )
            if result:
                counts["content_artifacts"] = (
                    result.get("count", 0) if isinstance(result, dict) else result[0]
                )
        except Exception as e:
            import utils.logger as logger

            logger.debug(f"Could not count artifacts: {e}")

        try:
            result = self._db.fetch_one(
                """
                SELECT COUNT(*) as count FROM artifacts
                WHERE author_id = ? AND artifact_type IN ('transcript', 'plexiscribe', 'plexiscript')
                """,
                (user_id,),
            )
            if result:
                counts["content_transcripts"] = (
                    result.get("count", 0) if isinstance(result, dict) else result[0]
                )
        except Exception as e:
            import utils.logger as logger

            logger.debug(f"Could not count transcripts: {e}")

        subject_id = _normalise_subject_id(user_id)
        # An empty needle would make the LIKE pre-filter '%%' and scan
        # every voice call across the DB boundary; no id is empty.
        if isinstance(subject_id, str) and not subject_id:
            counts["voice_voice_calls"] = 0
            return counts
        try:
            rows = self._db.fetch_all(
                """
                SELECT id, initiator_id, consented_participants
                FROM voice_calls
                WHERE initiator_id = ?
                   OR (consented_participants IS NOT NULL
                       AND consented_participants LIKE '%' || ? || '%' ESCAPE '\\')
                """,
                (subject_id, _escape_like_literal(str(subject_id))),
            )
            count = 0
            for row in rows or []:
                if _same_subject(row.get("initiator_id"), subject_id):
                    count += 1
                    continue
                consented = row.get("consented_participants")
                try:
                    parsed = (
                        json.loads(consented)
                        if isinstance(consented, str)
                        else consented
                    )
                except (ValueError, TypeError):
                    parsed = None
                if isinstance(parsed, list) and any(
                    _same_subject(participant, subject_id) for participant in parsed
                ):
                    count += 1
            counts["voice_voice_calls"] = count
        except Exception as e:
            import utils.logger as logger

            logger.debug(f"Could not count voice calls: {e}")

        return counts


# Bound used by the streaming generation path before it commits to a format.
# Below it the export is finalized and serialized exactly like the legacy path
# (whole-payload scrubbing, one envelope serialization); above it categories
# are written to the artifact as they are collected so peak memory never
# tracks the subject's total row count.
SMALL_EXPORT_MAX_ROWS = 10_000
SMALL_EXPORT_MAX_BYTES = 8 * 1024 * 1024

# The collect_all implementation above, captured so iter_raw_categories can
# tell a genuine DataCollector from a test double / subclass override that
# replaced collect_all and must keep being called.
_ORIGINAL_COLLECT_ALL = DataCollector.collect_all


def buffer_small_export(
    entries: Iterator[Tuple[str, Any]],
    max_rows: int = SMALL_EXPORT_MAX_ROWS,
    max_bytes: int = SMALL_EXPORT_MAX_BYTES,
) -> Tuple[Dict[str, Any], bool]:
    """Drain ``entries`` until it is small enough to finalize in one shot.

    Returns ``(buffered, exhausted)``. When ``exhausted`` is true the whole
    export was buffered and can go through the legacy whole-payload pipeline;
    otherwise the caller streams ``buffered`` plus the unconsumed remainder.
    Bounded by construction: at most ``max_rows`` records / ``max_bytes`` of
    compact JSON are held before the decision.
    """
    buffered: Dict[str, Any] = {}
    rows = 0
    approx_bytes = 0
    encoder = json.JSONEncoder(default=str)
    for key, value in entries:
        buffered[key] = value
        rows += sum(export_record_counts({key: value}).values())
        if rows > max_rows:
            return buffered, False
        # Measure without materializing the encoded category: a single huge
        # category must not cost an extra full copy just to size it.
        approx_bytes += sum(len(chunk) for chunk in encoder.iterencode(value))
        if approx_bytes > max_bytes:
            return buffered, False
    return buffered, True
