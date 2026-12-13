"""
DSAR Data Collector - Thin Orchestrator

Composes domain-specific collectors to assemble complete user data exports
for GDPR Article 20 Right to Data Portability compliance.
"""

from src.core.security.hardening import require_identifier

import json
import time
from typing import Any, Dict

import utils.logger as logger

from .config import legally_required_pii_fields
from .privacy import (
    ExportScopeViolation,
    _canonical_subject_id,
    redact_internal_fields,
    scrub_third_party_pii,
    verify_export_scope,
)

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

    def collect_all(self, user_id: int) -> Dict[str, Any]:
        """
        Collect all user data organized by category.

        Returns a dictionary with all categories populated.
        """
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
        export_time = int(time.time())
        export_version = "1.0"

        result = {
            "exported_at": export_time,
            "user_id": user_id,
            "export_version": export_version,
        }

        warnings: list = []
        items = list(self._collectors.items())
        if not items:
            return result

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
                result[name] = collector.collect(user_id)
            except Exception as e:
                collector.record_error(str(e))
                result[name] = {}
            if getattr(collector, "collection_errors", None):
                for err in collector.collection_errors:
                    warnings.append(f"{name}: {err}")
                collector.collection_errors.clear()

        # Surface incomplete-export warnings in the export metadata so a
        # compliance artifact with missing categories is never presented
        # as complete.
        if warnings:
            logger.error(
                f"DSAR export for user {user_id} is INCOMPLETE: "
                f"{len(warnings)} category collection error(s)"
            )
            result["export_metadata"] = {
                "complete": False,
                "warnings": warnings,
            }

        # SECURITY: never hand back a payload that carries another data
        # subject's rows. A collector that lost its ownership predicate is a
        # cross-user PII breach; fail before any bytes are serialized.
        verify_export_scope(result, user_id)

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
        scrubbed = scrub_third_party_pii(result, legally_required=legally_required)
        # Final fail-closed gate: a collector that projects ``SELECT *`` must
        # never smuggle a secret hash, token, or server storage path into the
        # artifact. Applies to every category (and both generation paths —
        # manual admin and harvester — which share this orchestrator).
        return redact_internal_fields(scrubbed)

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
