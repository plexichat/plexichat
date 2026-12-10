"""Per-user saved message snippets ("quick replies") service.

A snippet is a private, reusable text template with a short display name,
owned by exactly one user. Every read and mutation is scoped by ``user_id``,
so a snippet id belonging to another account is indistinguishable from a
missing one. The library is capped per user, mirroring the other bounded
per-user collections, and account erasure removes the rows through
``src/core/erasure.py``.
"""

import time
from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

#: Hard ceiling on saved snippets per user. The library is rendered in full
#: in the manager dialog, so an unbounded list would let one account mount
#: unlimited rows on every open; 200 keeps it useful without dominating.
MAX_SNIPPETS_PER_USER = 200
#: A snippet name is a short label shown in the list and the composer picker.
MAX_NAME_LENGTH = 80
#: Aligns with the default maximum message length (4000): a snippet exists to
#: be inserted into the composer, so it can never be longer than a message.
MAX_CONTENT_LENGTH = 4000


class SnippetLimitError(Exception):
    """The user already holds the maximum number of saved snippets."""


class SnippetNotFoundError(Exception):
    """The snippet does not exist or is not owned by the caller.

    Deliberately one error for both cases: the route maps it to a single 404
    so a snippet id from another account cannot be probed.
    """


def _now_ms() -> int:
    return int(time.time() * 1000)


def _row_value(row: Any, key: str, index: int) -> Any:
    if isinstance(row, dict):
        return row.get(key)
    try:
        return row[index]
    except Exception:
        return None


class SnippetService:
    """Private, per-user library of reusable composer text."""

    MAX_SNIPPETS_PER_USER = MAX_SNIPPETS_PER_USER
    MAX_NAME_LENGTH = MAX_NAME_LENGTH
    MAX_CONTENT_LENGTH = MAX_CONTENT_LENGTH

    def __init__(self, db):
        self._db = db

    # -- validation -----------------------------------------------------

    @classmethod
    def _valid_name(cls, name: Any) -> str:
        if not isinstance(name, str):
            raise ValueError("Name must be text")
        cleaned = name.strip()
        if not cleaned:
            raise ValueError("Name cannot be empty")
        if len(cleaned) > cls.MAX_NAME_LENGTH:
            raise ValueError(f"Name cannot exceed {cls.MAX_NAME_LENGTH} characters")
        return cleaned

    @classmethod
    def _valid_content(cls, content: Any) -> str:
        if not isinstance(content, str):
            raise ValueError("Content must be text")
        # Keep the stored text byte-for-byte (a snippet may be formatted
        # markdown), but refuse whitespace-only entries that would insert
        # nothing useful into the composer.
        if not content.strip():
            raise ValueError("Content cannot be empty")
        if len(content) > cls.MAX_CONTENT_LENGTH:
            raise ValueError(
                f"Content cannot exceed {cls.MAX_CONTENT_LENGTH} characters"
            )
        return content

    # -- storage --------------------------------------------------------

    def _get_owned(self, user_id: int, snippet_id: int) -> Optional[Any]:
        return self._db.fetch_one(
            "SELECT id, user_id, name, content, created_at, updated_at "
            "FROM user_snippets WHERE id = ? AND user_id = ?",
            (snippet_id, user_id),
        )

    @staticmethod
    def _serialize(row: Any) -> Dict[str, Any]:
        return {
            "id": _row_value(row, "id", 0),
            "name": _row_value(row, "name", 2),
            "content": _row_value(row, "content", 3),
            "created_at": _row_value(row, "created_at", 4),
            "updated_at": _row_value(row, "updated_at", 5),
        }

    # -- public API -----------------------------------------------------

    def create(self, user_id: int, name: Any, content: Any) -> Dict[str, Any]:
        """Save one snippet for ``user_id``, enforcing the per-user cap.

        Raises :class:`ValueError` for an empty/oversized field and
        :class:`SnippetLimitError` when the library is full.
        """
        clean_name = self._valid_name(name)
        clean_content = self._valid_content(content)
        snippet_id = generate_snowflake_id()
        now = _now_ms()
        # The COUNT lives in the INSERT itself so the cap is re-checked
        # atomically with the write on SQLite's serialized writers; a racing
        # pair on PostgreSQL can at worst overshoot by the number of
        # concurrent inserts, which is harmless for a private library.
        self._db.execute(
            "INSERT INTO user_snippets "
            "(id, user_id, name, content, created_at, updated_at) "
            "SELECT ?, ?, ?, ?, ?, ? "
            "WHERE (SELECT COUNT(*) FROM user_snippets WHERE user_id = ?) < ?",
            (
                snippet_id,
                user_id,
                clean_name,
                clean_content,
                now,
                now,
                user_id,
                self.MAX_SNIPPETS_PER_USER,
            ),
        )
        row = self._get_owned(user_id, snippet_id)
        if row is None:
            raise SnippetLimitError("Snippet limit reached")
        logger.debug(f"User {user_id} saved snippet {snippet_id}")
        return self._serialize(row)

    def list(self, user_id: int) -> List[Dict[str, Any]]:
        """List only the caller's snippets, alphabetically by name."""
        rows = self._db.fetch_all(
            "SELECT id, user_id, name, content, created_at, updated_at "
            "FROM user_snippets WHERE user_id = ? ORDER BY name ASC, id ASC",
            (user_id,),
        )
        return [self._serialize(row) for row in rows or []]

    def update(
        self,
        user_id: int,
        snippet_id: int,
        name: Any = None,
        content: Any = None,
    ) -> Dict[str, Any]:
        """Update one of the caller's snippets; other owners get 404.

        Raises :class:`SnippetNotFoundError` when the row is missing or owned
        by somebody else, and :class:`ValueError` for invalid/absent fields.
        """
        if self._get_owned(user_id, snippet_id) is None:
            raise SnippetNotFoundError("Snippet not found")

        assignments: List[str] = []
        params: List[Any] = []
        if name is not None:
            assignments.append("name = ?")
            params.append(self._valid_name(name))
        if content is not None:
            assignments.append("content = ?")
            params.append(self._valid_content(content))
        if not assignments:
            raise ValueError("Either name or content must be provided")

        assignments.append("updated_at = ?")
        params.append(_now_ms())
        params.extend((snippet_id, user_id))
        self._db.execute(
            "UPDATE user_snippets SET "
            + ", ".join(assignments)
            + " WHERE id = ? AND user_id = ?",
            tuple(params),
        )
        row = self._get_owned(user_id, snippet_id)
        if row is None:
            # Deleted between the ownership check and the update.
            raise SnippetNotFoundError("Snippet not found")
        logger.debug(f"User {user_id} updated snippet {snippet_id}")
        return self._serialize(row)

    def delete(self, user_id: int, snippet_id: int) -> bool:
        """Delete one of the caller's snippets; other users are untouched."""
        cursor = self._db.execute(
            "DELETE FROM user_snippets WHERE id = ? AND user_id = ?",
            (snippet_id, user_id),
        )
        removed = bool(getattr(cursor, "rowcount", 0))
        if removed:
            logger.debug(f"User {user_id} deleted snippet {snippet_id}")
        return removed
