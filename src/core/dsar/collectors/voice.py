"""
Voice collector for voice_states, voice_calls, and artifacts tables.

Collects voice state data, voice calls (initiated or consented to), and linked
artifacts (voice_call and transcript types) authored by the user.
Transcript text is included inline for DSAR portability.
"""

import json
from typing import Any, Dict, List

from ..base import BaseCollector


def _escape_like_literal(text: str) -> str:
    """Escape LIKE metacharacters so ``text`` is matched literally."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _normalise_subject_id(value: Any) -> Any:
    """Return the canonical identity for a subject/participant id value.

    Int-like values (``int``, integral ``float``, digit ``str``) normalise
    to ``int`` so the SQL LIKE needle and the Python post-filter agree
    whatever type a driver/caller handed back. ``bool`` is never an id
    (``True == 1`` must not alias user 1) and non-numeric strings stay
    literal strings, preserving the escaped-needle semantics.
    """
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else value
    if isinstance(value, str):
        text = value.strip()
        digits = text[1:] if text[:1] in "+-" else text
        if digits and digits.isascii() and digits.isdigit():
            return int(text)
        return value
    return value


def _same_subject(left: Any, right: Any) -> bool:
    """True when both values normalise to the same typed identity."""
    # A bool on either side is never a subject identity: both sides
    # normalising ``True`` to the string ``"True"`` would otherwise make
    # a bool subject match a JSON ``[true]`` participant exactly.
    if isinstance(left, bool) or isinstance(right, bool):
        return False
    left_id = _normalise_subject_id(left)
    right_id = _normalise_subject_id(right)
    return type(left_id) is type(right_id) and left_id == right_id


def _canonical_int_subject_id(value: Any) -> Any:
    """Return the canonical int subject id, or ``None`` when there is none.

    Reuses :func:`_normalise_subject_id`: int-like encodings (``int``,
    integral ``float``, ASCII digit ``str``) become ``int``, while a
    ``bool`` (normalised to ``"True"``/``"False"``, never an id), a
    non-integral float, an empty/non-ASCII/non-numeric string, or
    ``None`` has no canonical identity and must fail closed instead of
    binding raw to ``WHERE <owner> = ?`` -- on SQLite a raw ``True``
    there aliases user 1.
    """
    subject_id = _normalise_subject_id(value)
    return subject_id if type(subject_id) is int else None


class VoiceCollector(BaseCollector):
    """Collects voice state, call, and artifact data."""

    def collect(self, user_id: int) -> Dict[str, Any]:
        """Collect all voice-related data."""
        return {
            "voice_states": self._collect_voice_states(user_id),
            "voice_calls": self._collect_voice_calls(user_id),
            "voice_call_artifacts": self._collect_call_artifacts(user_id),
            "transcripts": self._collect_transcripts(user_id),
        }

    def _collect_voice_states(self, user_id: int) -> List[Dict[str, Any]]:
        """Collect voice_states."""
        # Canonicalise before binding: raw True would alias user 1 on
        # SQLite (DataCollector.collect_all already canonicalises, but a
        # direct caller of this collector must fail closed too).
        subject_id = _canonical_int_subject_id(user_id)
        if subject_id is None:
            return []
        try:
            rows = self._db.fetch_all(
                "SELECT * FROM voice_states WHERE user_id = ?", (subject_id,)
            )
            return [dict(row) for row in rows]
        except Exception as e:
            import utils.logger as logger

            logger.error(f"Failed to collect voice states for user {subject_id}: {e}")
            return []

    def _collect_voice_calls(self, user_id: int) -> List[Dict[str, Any]]:
        """Collect voice_calls where user is initiator or consented participant."""
        subject_id = _normalise_subject_id(user_id)
        # An empty needle would make the LIKE pre-filter '%%' and scan
        # every voice call across the DB boundary; no id is empty.
        if isinstance(subject_id, str) and not subject_id:
            return []
        try:
            rows = self._db.fetch_all(
                """
                SELECT * FROM voice_calls
                WHERE initiator_id = ?
                   OR (consented_participants IS NOT NULL
                       AND consented_participants LIKE '%' || ? || '%' ESCAPE '\\')
                """,
                (subject_id, _escape_like_literal(str(subject_id))),
            )
            if not rows:
                return []
            filtered = []
            for row in rows:
                if _same_subject(row.get("initiator_id"), subject_id):
                    filtered.append(dict(row))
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
                    filtered.append(dict(row))
            return filtered
        except Exception as e:
            import utils.logger as logger

            logger.error(f"Failed to collect voice calls for user {user_id}: {e}")
            return []

    def _collect_call_artifacts(self, user_id: int) -> List[Dict[str, Any]]:
        """Collect voice_call type artifacts."""
        subject_id = _canonical_int_subject_id(user_id)
        if subject_id is None:
            return []
        try:
            rows = self._db.fetch_all(
                """
                SELECT * FROM artifacts
                WHERE author_id = ? AND artifact_type = 'voice_call'
                """,
                (subject_id,),
            )
            return [dict(row) for row in rows]
        except Exception as e:
            import utils.logger as logger

            logger.error(
                f"Failed to collect voice call artifacts for user {subject_id}: {e}"
            )
            return []

    def _collect_transcripts(self, user_id: int) -> List[Dict[str, Any]]:
        """Collect transcript type artifacts with flattened text."""
        subject_id = _canonical_int_subject_id(user_id)
        if subject_id is None:
            return []
        try:
            rows = self._db.fetch_all(
                """
                SELECT * FROM artifacts
                WHERE author_id = ? AND artifact_type = 'transcript'
                """,
                (subject_id,),
            )
            result = []
            for row in rows:
                r = dict(row)
                payload = r.get("payload")
                if isinstance(payload, str):
                    try:
                        payload = json.loads(payload)
                    except (ValueError, TypeError):
                        payload = {}
                if isinstance(payload, dict):
                    r["transcript_text"] = payload.get("text", "")
                result.append(r)
            return result
        except Exception as e:
            import utils.logger as logger

            logger.error(f"Failed to collect transcripts for user {subject_id}: {e}")
            return []
