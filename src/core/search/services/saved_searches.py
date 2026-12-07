"""
Saved searches service - Business logic for saved search queries.
"""

from typing import Optional, List, Dict, Any

from src.core.base import SnowflakeID, timestamp_ms, generate_id
import utils.logger as logger


#: Scopes the message-search modal can run a query under. A saved search keeps
#: the scope it was saved with, so re-running it restores the same mode.
SEARCH_SCOPES = ("channel", "server", "global")

#: Scope used when a caller (or a row saved before scopes existed) omits one.
DEFAULT_SEARCH_SCOPE = "global"


class SavedSearchLimitError(ValueError):
    """The user already holds the maximum number of saved searches."""


class SavedSearchesService:
    """Service for saved searches operations."""

    MAX_SAVED_SEARCHES_PER_USER = 50
    MAX_NAME_LENGTH = 100
    MAX_QUERY_LENGTH = 500
    SCOPES = SEARCH_SCOPES
    DEFAULT_SCOPE = DEFAULT_SEARCH_SCOPE

    def __init__(self, db: Any) -> None:
        """Initialize saved searches service."""
        from ..repositories.saved_searches import SavedSearchesRepository

        self._db = db
        self._repo = SavedSearchesRepository(db)

    # -- validation -----------------------------------------------------

    @classmethod
    def _valid_name(cls, name: Any) -> str:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Name cannot be empty")
        cleaned = name.strip()
        if len(cleaned) > cls.MAX_NAME_LENGTH:
            raise ValueError(f"Name cannot exceed {cls.MAX_NAME_LENGTH} characters")
        return cleaned

    @classmethod
    def _valid_query(cls, query: Any) -> str:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("Query cannot be empty")
        cleaned = query.strip()
        if len(cleaned) > cls.MAX_QUERY_LENGTH:
            raise ValueError(f"Query cannot exceed {cls.MAX_QUERY_LENGTH} characters")
        return cleaned

    @classmethod
    def _valid_scope(cls, scope: Any) -> str:
        if scope is None:
            return cls.DEFAULT_SCOPE
        if not isinstance(scope, str) or scope not in cls.SCOPES:
            raise ValueError("Scope must be one of: " + ", ".join(cls.SCOPES))
        return scope

    # -- public API -----------------------------------------------------

    def create_search(
        self,
        user_id: SnowflakeID,
        name: str,
        query: str,
        scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Create (or refresh) a saved search for a user.

        A name is the user's handle for the entry, so saving the same name
        again updates that row's query and scope instead of accumulating
        duplicates in the tray.

        Args:
            user_id: ID of the user
            name: Name for the saved search
            query: Search query string
            scope: Search scope (channel, server or global)

        Returns:
            Saved search data

        Raises:
            SavedSearchLimitError: If the per-user cap is reached
            ValueError: If a field is empty, oversized or the scope is unknown
        """
        clean_name = self._valid_name(name)
        clean_query = self._valid_query(query)
        clean_scope = self._valid_scope(scope)

        existing = self._repo.get_by_name(user_id, clean_name)
        if existing is not None:
            self._repo.update(
                existing["id"], user_id, query=clean_query, scope=clean_scope
            )
            logger.debug(f"User {user_id} refreshed saved search '{clean_name}'")
            search = self.get_search(existing["id"], user_id)
            if search is None:
                raise RuntimeError("Failed to retrieve updated search")
            return search

        if self._repo.count(user_id) >= self.MAX_SAVED_SEARCHES_PER_USER:
            raise SavedSearchLimitError(
                f"Maximum saved searches limit reached "
                f"({self.MAX_SAVED_SEARCHES_PER_USER})"
            )

        search_id = generate_id()
        self._repo.create(
            search_id=search_id,
            user_id=user_id,
            name=clean_name,
            query=clean_query,
            scope=clean_scope,
            created_at=timestamp_ms(),
        )

        logger.debug(f"User {user_id} created saved search '{clean_name}'")
        search = self.get_search(search_id, user_id)
        if search is None:
            raise RuntimeError("Failed to retrieve created search")
        return search

    def get_search(
        self,
        search_id: SnowflakeID,
        user_id: SnowflakeID,
    ) -> Optional[Dict[str, Any]]:
        """
        Get a saved search by ID.

        Args:
            search_id: ID of the saved search
            user_id: ID of the user

        Returns:
            Saved search data, or None if not found
        """
        return self._repo.get(search_id, user_id)

    def get_all_searches(self, user_id: SnowflakeID) -> List[Dict[str, Any]]:
        """
        Get all saved searches for a user.

        Args:
            user_id: ID of the user

        Returns:
            List of saved search data
        """
        return self._repo.get_all(user_id)

    def update_search(
        self,
        search_id: SnowflakeID,
        user_id: SnowflakeID,
        name: Optional[str] = None,
        query: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Update a saved search.

        Args:
            search_id: ID of the saved search
            user_id: ID of the user
            name: New name (optional)
            query: New query (optional)
            scope: New scope (optional)

        Returns:
            Updated saved search data

        Raises:
            ValueError: If no field is provided, or if a value is invalid
        """
        if name is None and query is None and scope is None:
            raise ValueError("Either name, query or scope must be provided")

        clean_name = self._valid_name(name) if name is not None else None
        clean_query = self._valid_query(query) if query is not None else None
        clean_scope = self._valid_scope(scope) if scope is not None else None

        # Check if search exists
        existing = self._repo.get(search_id, user_id)
        if not existing:
            raise ValueError("Saved search not found")

        self._repo.update(search_id, user_id, clean_name, clean_query, clean_scope)

        logger.debug(f"User {user_id} updated saved search {search_id}")
        search = self.get_search(search_id, user_id)
        if search is None:
            raise RuntimeError("Failed to retrieve updated search")
        return search

    def delete_search(
        self,
        search_id: SnowflakeID,
        user_id: SnowflakeID,
    ) -> bool:
        """
        Delete a saved search owned by the user.

        Args:
            search_id: ID of the saved search
            user_id: ID of the user

        Returns:
            True if a row was deleted, False if it was missing or not owned
        """
        result = self._repo.delete(search_id, user_id)
        logger.debug(f"User {user_id} deleted saved search {search_id}")
        return result
