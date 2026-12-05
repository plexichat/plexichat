"""
Private user notes mixin - per-(owner, target) profile notes.

A signed-in user can attach a private note to another user's profile.
The note is stored by the existing ``UserNotesService`` in
``auth_user_notes`` (``UNIQUE(user_id, target_user_id)``, encrypted at
rest, cascade-deleted from both sides on account erasure) and is only
ever read or written through these owner-scoped handlers: the author is
always the verified token's user id, never a caller-supplied id, so one
user's note about a target is invisible -- and undeletable -- to every
other user, including the target. The note is never added to the public
profile, member-list, search, or DSAR payloads.

* ``GET    /users/{user_id}/note`` - caller's note about ``user_id``
  (``note: null`` when none exists; 404 when the target does not exist)
* ``PUT    /users/{user_id}/note`` - create or replace that note
* ``DELETE /users/{user_id}/note`` - delete that note (404 when the
  caller has none about this target, e.g. a note authored by someone else)
"""

from fastapi import HTTPException, Depends

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import SnowflakeID, SuccessResponse
from src.api.schemas.users import (
    PrivateUserNoteResponse,
    PrivateUserNoteUpdate,
)
from src.core.security.hardening import parse_id
from .helpers import require_user_token


def _error(status_code: int, message: str) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"error": {"code": status_code, "message": message}},
    )


class PrivateNotesMixin:
    def _note_service(self):
        """Build the notes service over the shared DB (or fail as a 500)."""
        try:
            db = api.get_db()
        except Exception as e:  # api.get_db raises before api.setup()
            logger.error(f"Database unavailable for user notes: {e}")
            raise _error(500, "Internal server error") from e
        if db is None:
            logger.error("Database unavailable for user notes")
            raise _error(500, "Internal server error")
        from src.core.auth.services.user_notes import UserNotesService

        return UserNotesService(db)

    @staticmethod
    def _parse_target(user_id: str) -> int:
        try:
            return parse_id(user_id, "user ID")
        except (ValueError, TypeError):
            raise _error(400, "Invalid user ID") from None

    @staticmethod
    def _require_target_exists(target_id: int) -> None:
        auth = api.get_auth()
        if not auth:
            logger.error("Auth module not available")
            raise _error(500, "Auth module not available")
        if not auth.get_user(target_id):
            raise _error(404, "User not found")

    @staticmethod
    def _to_response(target_id: int, note_data) -> PrivateUserNoteResponse:
        if not note_data:
            return PrivateUserNoteResponse(
                id=None,
                target_user_id=SnowflakeID(target_id),
                note=None,
                created_at=None,
                updated_at=None,
            )
        return PrivateUserNoteResponse(
            id=SnowflakeID(int(note_data["id"])),
            target_user_id=SnowflakeID(int(note_data["target_user_id"])),
            note=note_data.get("note"),
            created_at=int(note_data["created_at"])
            if note_data.get("created_at") is not None
            else None,
            updated_at=int(note_data["updated_at"])
            if note_data.get("updated_at") is not None
            else None,
        )

    # Sync handlers on purpose: the notes service performs blocking DB
    # work, so FastAPI runs them in its worker threadpool (same rationale
    # as the profile PATCH handler).
    def get_private_user_note(
        self,
        user_id: str,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> PrivateUserNoteResponse:
        require_user_token(current_user)
        target_id = self._parse_target(user_id)
        owner_id = int(current_user.user_id)
        # A note about oneself can never exist (the service rejects it);
        # answer as "not found" rather than confirming anything.
        if target_id == owner_id:
            raise _error(404, "Note not found")
        self._require_target_exists(target_id)
        try:
            note_data = self._note_service().get_note(owner_id, target_id)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to read private note about user {target_id}: {e}",
                exc_info=True,
            )
            raise _error(500, "Internal server error") from e
        return self._to_response(target_id, note_data)

    def update_private_user_note(
        self,
        user_id: str,
        body: PrivateUserNoteUpdate,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> PrivateUserNoteResponse:
        require_user_token(current_user)
        target_id = self._parse_target(user_id)
        owner_id = int(current_user.user_id)
        if target_id == owner_id:
            raise _error(400, "Cannot create a note about yourself")
        self._require_target_exists(target_id)
        try:
            # ``update_note`` upserts: it creates when the caller has no
            # note about this target yet and replaces otherwise, keeping
            # exactly one note per (owner, target) pair.
            note_data = self._note_service().update_note(
                owner_id, target_id, body.note
            )
        except HTTPException:
            raise
        except ValueError as ve:
            # Empty/whitespace-only or over-length text. The messages are
            # fixed service strings (no caller data is echoed).
            raise _error(400, str(ve)) from ve
        except Exception as e:
            logger.error(
                f"Failed to save private note about user {target_id}: {e}",
                exc_info=True,
            )
            raise _error(500, "Internal server error") from e
        return self._to_response(target_id, note_data)

    def delete_private_user_note(
        self,
        user_id: str,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> SuccessResponse:
        require_user_token(current_user)
        target_id = self._parse_target(user_id)
        owner_id = int(current_user.user_id)
        if target_id == owner_id:
            raise _error(404, "Note not found")
        self._require_target_exists(target_id)
        service = self._note_service()
        try:
            existing = service.get_note(owner_id, target_id)
            if not existing:
                # Either the caller never wrote a note about this target
                # or the only note about them belongs to someone else.
                # Both are the same opaque 404: another user's note id
                # can never be probed or deleted through this endpoint.
                raise _error(404, "Note not found")
            service.delete_note(owner_id, target_id)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to delete private note about user {target_id}: {e}",
                exc_info=True,
            )
            raise _error(500, "Internal server error") from e
        return SuccessResponse(success=True, message="Private note deleted")
