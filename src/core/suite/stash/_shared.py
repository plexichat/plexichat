"""Shared exception types for the PlexiStash manager."""


class StashNotFoundError(LookupError):
    """Raised when an item is absent or not visible to the caller."""


class StashPermissionError(PermissionError):
    """Raised when a caller lacks the requested Stash permission."""


class StashValidationError(ValueError):
    """Raised for malformed Stash metadata."""


class StashStorageError(RuntimeError):
    """Raised when a referenced media object cannot be resolved."""


# A PlexiStash item/collection grant is a capability minted by ``created_by``
# after the item/collection authority check authenticated that issuer. The
# grant row's own ``revoked_at`` / ``expires_at`` flags are not an authorization
# decision on the issuer: the admin status-toggle writes ``account_locked = 1``
# and the deletion freeze writes ``deletion_status = 'frozen'`` straight into
# ``auth_users`` without touching ``stash_grants`` / ``stash_collection_grants``.
# A grant minted while the issuer was active therefore kept handing a
# collaborator read/list visibility on every worker after the issuer was
# disabled. Re-run the issuer-state gate at every grant consumption point,
# inside SQL so there is no cross-worker cache to clear, and fail closed on a
# missing, locked, frozen or malformed issuer row. Unqualified ``created_by``
# binds to the outer grant row in each caller.
GRANT_ISSUER_ACTIVE_SQL = (
    "EXISTS (SELECT 1 FROM auth_users u WHERE u.id = created_by "
    "AND COALESCE(u.account_locked, 0) = 0 "
    "AND LOWER(COALESCE(u.deletion_status, 'active')) IN ('active', 'none', ''))"
)


# A stash grant's SUBJECT (``subject_id``) is the collaborator who consumes
# the capability. The grant row's ``revoked_at`` / ``expires_at`` flags are not
# an authorization decision on that grantee: the admin status-toggle writes
# ``account_locked = 1`` and the deletion freeze writes
# ``deletion_status = 'frozen'`` straight into ``auth_users`` without touching
# ``stash_grants`` / ``stash_collection_grants``. Manager entry points can be
# reached with a subject id supplied by a cached credential or an internal
# caller, so the authoritative subject state must be re-read at every grant
# consumption point, inside SQL so there is no cross-worker cache to clear.
# Fail closed on a missing, locked, frozen or malformed subject row. Unqualified
# ``subject_id`` binds to the outer grant row in each caller.
GRANT_SUBJECT_ACTIVE_SQL = (
    # ``stash_grants.subject_id`` is TEXT (it also stores non-user subjects)
    # while ``auth_users.id`` is BIGINT. PostgreSQL refuses the bare
    # ``bigint = text`` comparison that SQLite silently coerces, so compare
    # on text explicitly; collection grants keep a BIGINT and cast the same
    # way.
    "EXISTS (SELECT 1 FROM auth_users su WHERE CAST(su.id AS TEXT) = CAST(subject_id AS TEXT) "
    "AND COALESCE(su.account_locked, 0) = 0 "
    "AND LOWER(COALESCE(su.deletion_status, 'active')) IN ('active', 'none', ''))"
)
