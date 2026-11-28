"""
Base class for user route handlers.

Provides shared helpers (cache invalidation, module access) used by all
mixins via multiple inheritance.
"""

from src.core.database import invalidate_pattern
from src.core.database.cache.session import _glob_safe_id
import utils.logger as logger


class UsersRouterBase:
    def _invalidate_user_cache(self, user_id: int) -> None:
        """Drop one user's cached rows without evicting unrelated users.

        The old ``user:*<id>*`` / ``user_data:*<id>*`` patterns widened the
        namespace: invalidating user 42 also evicted 142, 420 and every other
        cached key whose id merely contained ``42``. In a multi-node fleet a
        single profile write therefore forced a re-fetch of a large slice of
        the high-cardinality user namespace. Bind the pattern to the mutated
        id, refuse ids carrying glob metacharacters, and clear the exact
        ``user_data:int:<uid>`` row key written by the
        ``@cached(prefix="user_data")`` reader.
        """
        uid = _glob_safe_id(user_id)
        if uid is None:
            logger.warning(
                "Refusing to build user cache invalidation pattern from "
                "non-numeric user id %r",
                user_id,
            )
            return
        invalidate_pattern(f"user_data:int:{uid}")
        invalidate_pattern(f"user_data:{uid}")
        invalidate_pattern(f"user:{uid}")
        invalidate_pattern(f"user:{uid}:*")
