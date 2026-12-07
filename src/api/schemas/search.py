"""
Search schemas - Request/response models for search endpoints.
"""

from typing import Optional, List
from pydantic import BaseModel, Field, ConfigDict
from .common import SnowflakeID
from .messages import MessageResponse
from src.core.search.services.saved_searches import SavedSearchesService


class UserSearchResultResponse(BaseModel):
    """User search result equivalent to UserSearchResult.

    ``id`` mirrors ``user_id`` so clients can rely on a stable primary key.
    """

    model_config = ConfigDict(from_attributes=True)

    id: Optional[SnowflakeID] = None
    user_id: SnowflakeID
    username: str
    display_name: Optional[str] = None
    avatar_url: Optional[str] = None
    badges: List[str] = Field(default_factory=list)
    score: float = 0.0


class ServerSearchResultResponse(BaseModel):
    """Server search result equivalent to ServerSearchResult."""

    model_config = ConfigDict(from_attributes=True)

    server_id: SnowflakeID
    name: str
    description: Optional[str] = None
    icon_url: Optional[str] = None
    member_count: int = 0
    category: Optional[str] = None
    score: float = 0.0


class MessageSearchPageResponse(BaseModel):
    """Paginated message search results."""

    model_config = ConfigDict(from_attributes=True)

    results: List[MessageResponse]
    next_cursor: Optional[str] = None


class UserSearchPageResponse(BaseModel):
    """Paginated user search results.

    Canonical envelope: ``{"items": [...], "total": n}``. ``total`` is the
    number of results in the current page (cursor pagination does not expose
    a global count); keep reading ``next_cursor`` to fetch further pages.
    ``results`` is a legacy alias of ``items`` kept for backward compatibility.
    """

    model_config = ConfigDict(from_attributes=True)

    items: List[UserSearchResultResponse] = Field(default_factory=list)
    total: int = 0
    results: List[UserSearchResultResponse] = Field(default_factory=list)
    next_cursor: Optional[str] = None


class ServerSearchPageResponse(BaseModel):
    """Paginated server search results."""

    model_config = ConfigDict(from_attributes=True)

    results: List[ServerSearchResultResponse]
    next_cursor: Optional[str] = None


class SavedSearchCreateRequest(BaseModel):
    """Body for saving the current message search.

    ``scope`` is one of the scopes the search modal offers: ``channel``,
    ``server`` or ``global``. The service validates membership so an unknown
    scope answers 400 instead of being stored.
    """

    name: str = Field(
        ...,
        min_length=1,
        max_length=SavedSearchesService.MAX_NAME_LENGTH,
        description="Display name for the saved search",
    )
    query: str = Field(
        ...,
        min_length=1,
        max_length=SavedSearchesService.MAX_QUERY_LENGTH,
        description="Search query text",
    )
    scope: str = Field(
        default=SavedSearchesService.DEFAULT_SCOPE,
        max_length=16,
        description="Search scope: channel, server or global",
    )
