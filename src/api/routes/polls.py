"""
Poll routes - Message poll endpoints.
"""

from fastapi import APIRouter, HTTPException, Depends, Query

from src.core.polls.limits import validate_option_ids
from src.core.security.hardening import HardeningViolation, parse_id
from src.core.database import cached, invalidate_pattern
from src.core.telemetry.scrubbing import redact_secrets
from src.api.routes.users.helpers import authenticated_cache_key, require_user_token

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.polls import (
    PollCreateRequest,
    PollVoteRequest,
    PollResponse,
    PollResultsResponse,
    PollOptionResponse,
)
from src.api.schemas.common import ErrorResponse, SuccessResponse, SnowflakeID
from typing import List
from src.core.polls import (
    PollResultsVisibility,
    PollNotFoundError,
    PollOptionNotFoundError,
    PollEndedError,
    InvalidPollQuestionError,
    InvalidPollOptionError,
    PollOptionLimitError,
    InvalidPollDurationError,
    AlreadyVotedError,
    MultipleVoteNotAllowedError,
    PermissionDeniedError,
    MessageNotFoundError,
    PollAlreadyExistsError,
)


def _invalid_poll_id() -> HTTPException:
    return HTTPException(
        status_code=400,
        detail={"error": {"code": 400, "message": "Invalid poll ID"}},
    )


def _parse_poll_id(raw: str) -> int:
    """Parse a poll id from the path, refusing negatives/oversized values."""
    try:
        return parse_id(raw, "poll_id")
    except HardeningViolation as exc:
        raise _invalid_poll_id() from exc


router = APIRouter(prefix="/polls", tags=["Polls"])


# Poll detail/results are the hottest reads in this module: each cold call
# hydrates the poll row, its options, a voter aggregate and (for results) a
# per-option vote aggregation, then serializes the whole response. Memoize the
# serialized response for a short window. The key is partitioned per credential
# by ``authenticated_cache_key`` (bot tokens get their own namespace), and the
# caller re-checks channel access on every request *before* consulting the
# cache, so a revoked membership can never be served a cached body. Any poll
# mutation drops the whole namespace because counts are visible to other users.
_POLL_READ_CACHE_TTL = 10
_POLL_READ_DETAIL_PREFIX = "poll_read_detail_api"
_POLL_READ_RESULTS_PREFIX = "poll_read_results_api"


def _invalidate_poll_read_cache() -> None:
    """Drop all cached poll detail/results bodies after a mutation."""
    invalidate_pattern(f"{_POLL_READ_DETAIL_PREFIX}:*")
    invalidate_pattern(f"{_POLL_READ_RESULTS_PREFIX}:*")


def _poll_to_response(poll, include_vote_counts: bool = False) -> PollResponse:
    # Read-time scrub: question and option text are stored free text written
    # without credential scrubbing, so a secret pasted into an older row must
    # never reach a viewer of this non-admin poll read surface.
    options = [
        PollOptionResponse(
            id=opt.id,
            poll_id=opt.poll_id,
            text=redact_secrets(opt.text),
            position=opt.position,
            vote_count=opt.vote_count if include_vote_counts else None,
        )
        for opt in poll.options
    ]
    return PollResponse(
        id=poll.id,
        message_id=poll.message_id,
        question=redact_secrets(poll.question),
        created_by=poll.created_by,
        created_at=poll.created_at,
        ends_at=poll.ends_at,
        ended_at=poll.ended_at,
        allow_multiple_choice=poll.allow_multiple_choice,
        results_visibility=poll.results_visibility.value
        if isinstance(poll.results_visibility, PollResultsVisibility)
        else str(poll.results_visibility),
        options=options,
        total_votes=poll.total_votes,
        is_ended=poll.is_ended,
    )


def _results_to_response(results) -> PollResultsResponse:
    poll_response = _poll_to_response(results.poll, include_vote_counts=False)
    options = [
        PollOptionResponse(
            id=opt.id,
            poll_id=opt.poll_id,
            text=redact_secrets(opt.text),
            position=opt.position,
            vote_count=opt.vote_count,
        )
        for opt in results.options
    ]
    return PollResultsResponse(
        poll=poll_response,
        options=options,
        total_votes=results.total_votes,
        user_voted=results.user_voted,
        user_votes=results.user_votes,
    )


@cached(
    ttl=_POLL_READ_CACHE_TTL,
    prefix=_POLL_READ_DETAIL_PREFIX,
    key_builder=authenticated_cache_key(_POLL_READ_DETAIL_PREFIX),
)
async def _load_poll_detail(*, poll_id: int, current_user: TokenInfo) -> dict:
    """Cold path for GET /polls/{id}: hydrate and serialize a poll.

    Returns a plain JSON-safe dict so a cache hit (which yields a dict) and a
    miss are byte-for-byte identical after the caller re-validates the model.
    """
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    poll = polls_module.get_poll(poll_id, current_user.user_id)
    if not poll:
        raise PollNotFoundError("Poll not found")
    return _poll_to_response(poll).model_dump(mode="json")


@cached(
    ttl=_POLL_READ_CACHE_TTL,
    prefix=_POLL_READ_RESULTS_PREFIX,
    key_builder=authenticated_cache_key(_POLL_READ_RESULTS_PREFIX),
)
async def _load_poll_results(*, poll_id: int, current_user: TokenInfo) -> dict:
    """Cold path for GET /polls/{id}/results."""
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    results = polls_module.get_results(poll_id, current_user.user_id)
    return _results_to_response(results).model_dump(mode="json")


@router.post(
    "",
    response_model=PollResponse,
    summary="Create poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll request"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Message not found"},
        409: {"model": ErrorResponse, "description": "Message already has a poll"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_poll(
    body: PollCreateRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResponse:
    """
    Create a new interactive poll attached to a message.
    """
    # A bot token's ``user_id`` is its human owner. Poll creation is an
    # owner-scoped decision and must not be taken with a delegated credential.
    require_user_token(current_user)
    polls_module = api.get_polls()
    messaging = api.get_messaging()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )

    try:
        poll = polls_module.create_poll(
            user_id=current_user.user_id,
            message_id=_parse_poll_id(body.message_id),
            question=body.question,
            options=list(body.options),
            duration_hours=body.duration_hours,
            allow_multiple_choice=body.allow_multiple_choice,
            results_visibility=PollResultsVisibility(body.results_visibility),
        )

        if messaging:
            try:
                messaging.update_message_metadata(
                    current_user.user_id, poll.message_id, {"poll_id": poll.id}
                )
            except Exception:
                logger.debug("Failed to update poll metadata on message")

        _invalidate_poll_read_cache()
        return _poll_to_response(poll)
    except (
        InvalidPollQuestionError,
        InvalidPollOptionError,
        PollOptionLimitError,
        InvalidPollDurationError,
        AlreadyVotedError,
        MultipleVoteNotAllowedError,
    ):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except PollAlreadyExistsError:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": 409, "message": "Resource already exists"}},
        )
    except MessageNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except PermissionDeniedError:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create poll: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/{poll_id}",
    response_model=PollResponse,
    summary="Get poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_poll(
    poll_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResponse:
    """
    Retrieve information about a specific poll.
    """
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        # Authz gate runs on EVERY request, before the cache lookup: a viewer
        # who lost channel access must not receive a still-warm cache body.
        if not polls_module.can_access_poll(pid, current_user.user_id):
            raise PollNotFoundError("Poll not found")
        data = await _load_poll_detail(poll_id=pid, current_user=current_user)
        return PollResponse.model_validate(data)
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get poll {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/{poll_id}/results",
    response_model=PollResultsResponse,
    summary="Get poll results",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_poll_results(
    poll_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResultsResponse:
    """
    Retrieve current voting results for a specific poll.
    """
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        # Same live authz gate as get_poll, ahead of the cache lookup.
        if not polls_module.can_access_poll(pid, current_user.user_id):
            raise PollNotFoundError("Poll not found")
        data = await _load_poll_results(poll_id=pid, current_user=current_user)
        return PollResultsResponse.model_validate(data)
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get poll results {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/{poll_id}/voters",
    response_model=List[SnowflakeID],
    summary="Get poll voters",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_poll_voters(
    poll_id: str,
    # SECURITY: poll_voters is attacker-growable (one row per vote)
    # and this route serialized the entire roster on every request.
    # Bound both the page size and how deep a caller may page so a
    # single listing cannot materialize every voter row. Internal
    # no-limit callers are untouched.
    limit: int = Query(200, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[SnowflakeID]:
    """
    Retrieve the discrete voter roster for a specific poll.

    Only the poll creator (or a moderator with
    ``admin.polls.view_voters``) may view the roster. The response honors
    the poll's results-visibility setting: ``AFTER_VOTE`` polls never
    expose voters, and ``AFTER_END`` polls only once ended. Voter ids are
    serialized as decimal strings so a browser client never rounds them.
    """
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        voters = polls_module.get_voters(
            pid, current_user.user_id, limit=limit, offset=offset
        )
        return [SnowflakeID(str(v)) for v in voters]
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except PermissionDeniedError:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get poll voters {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{poll_id}/vote",
    response_model=PollResultsResponse,
    summary="Vote on poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll vote"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def vote_on_poll(
    poll_id: str,
    body: PollVoteRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResultsResponse:
    """
    Cast or update a vote on a specific poll.
    """
    # A bot token's ``user_id`` is its human owner. Casting a vote is an
    # owner-scoped decision and must not be taken with a delegated credential.
    require_user_token(current_user)
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        results = polls_module.vote(
            user_id=current_user.user_id,
            poll_id=pid,
            option_ids=validate_option_ids(body.option_ids),
        )
        _invalidate_poll_read_cache()
        return _results_to_response(results)
    except (
        PollOptionNotFoundError,
        PollEndedError,
        AlreadyVotedError,
        MultipleVoteNotAllowedError,
        InvalidPollOptionError,
    ):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except PermissionDeniedError:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to vote on poll {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.put(
    "/{poll_id}/vote",
    response_model=PollResultsResponse,
    summary="Change vote on poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll vote"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def change_vote_on_poll(
    poll_id: str,
    body: PollVoteRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResultsResponse:
    """
    Replace the current user's existing vote on a poll with a new selection.
    """
    # A bot token's ``user_id`` is its human owner. Revising a vote is an
    # owner-scoped decision and must not be taken with a delegated credential.
    require_user_token(current_user)
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        results = polls_module.change_vote(
            user_id=current_user.user_id,
            poll_id=pid,
            option_ids=validate_option_ids(body.option_ids),
        )
        _invalidate_poll_read_cache()
        return _results_to_response(results)
    except (
        PollOptionNotFoundError,
        PollEndedError,
        MultipleVoteNotAllowedError,
        InvalidPollOptionError,
    ):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to change vote on poll {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{poll_id}/close",
    response_model=PollResponse,
    summary="Close poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll request"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def close_poll(
    poll_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> PollResponse:
    """
    Manually end a poll, preventing further voting.
    """
    # A bot token's ``user_id`` is its human owner. Creator-only poll
    # lifecycle decisions must not be taken with a delegated credential.
    require_user_token(current_user)
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        poll = polls_module.close_poll(current_user.user_id, pid)
        _invalidate_poll_read_cache()
        return _poll_to_response(poll)
    except (PollEndedError, InvalidPollDurationError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except PermissionDeniedError:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to close poll {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/{poll_id}",
    response_model=SuccessResponse,
    summary="Delete poll",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid poll ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Poll not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_poll(
    poll_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Permanently delete a poll and all associated votes.
    """
    # A bot token's ``user_id`` is its human owner. Creator-only poll
    # lifecycle decisions must not be taken with a delegated credential.
    require_user_token(current_user)
    polls_module = api.get_polls()
    if not polls_module:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Polls module not available"}},
        )
    pid = _parse_poll_id(poll_id)

    try:
        polls_module.delete_poll(current_user.user_id, pid)
        _invalidate_poll_read_cache()
        return SuccessResponse(success=True, message=None)
    except PollNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except PermissionDeniedError:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete poll {poll_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
