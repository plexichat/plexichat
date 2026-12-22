"""
Bounded registry for detached (fire-and-forget) asyncio tasks.

Fan-out work -- WebSocket broadcasts, typing indicators, read receipts,
reaction events -- is scheduled as a detached task so the HTTP response never
waits on recipient resolution or delivery. A bare ``asyncio.create_task``
there has no ceiling, no owner and no exception handling:

* the loop keeps only a weak reference, so a task can be garbage-collected
  mid-flight;
* an exception escaping the coroutine is reported at collection time as
  "Task exception was never retrieved" (inner handlers cover expected
  failures, but a cancellation race or a failure in the handler itself is
  still lost);
* a burst arriving faster than the dispatcher can fan out spawns one task
  each, so a slow dispatcher (large guild, slow peer, DB stall) grows memory
  without limit.

:class:`BoundedTaskRegistry` keeps strong references, reaps tasks in done
callbacks (which also retrieves their result/exception), and sheds work past
a hard cap. Fan-out is best-effort -- the response is already committed and
clients refetch -- so overload must not grow the process. Shedding closes the
coroutine instead of leaving it un-awaited.
"""

import asyncio
from typing import Any, Coroutine, Set, Tuple

import utils.logger as logger

DEFAULT_MAX_PENDING_TASKS = 256

# Log the first shed and then every N, so a sustained overload is visible
# without turning one warning per dropped task into its own flood.
_WARNING_EVERY = 100


class BoundedTaskRegistry:
    """Track, reap and cap detached tasks belonging to one fan-out family.

    One instance per family (or module) keeps the cap scoped: a burst of
    typing events cannot shed message broadcasts, and each family's backlog
    is observable on its own.

    ``spawn`` returns ``True`` when the coroutine was scheduled and ``False``
    when the cap was reached and it was shed (and closed). Done callbacks drop
    the strong reference and call ``task.exception()`` so a failure is
    retrieved and logged rather than reported at garbage-collection time.
    """

    def __init__(self, name: str, max_pending: int = DEFAULT_MAX_PENDING_TASKS):
        if max_pending < 0:
            raise ValueError("max_pending must be non-negative")
        self.name = name
        self.max_pending = max_pending
        self._tasks: Set["asyncio.Task[Any]"] = set()
        self._dropped = 0

    @property
    def pending(self) -> int:
        """Number of in-flight tasks currently held by the registry."""
        return len(self._tasks)

    @property
    def dropped(self) -> int:
        """Number of tasks shed after the cap was reached."""
        return self._dropped

    def pending_tasks(self) -> Tuple["asyncio.Task[Any]", ...]:
        """Snapshot of the in-flight tasks (diagnostics and tests)."""
        return tuple(self._tasks)

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> bool:
        """Schedule ``coro`` under the registry, or shed it at the cap.

        Returns ``False`` when the work was shed. The coroutine is closed in
        that case: leaving it un-awaited would emit a "coroutine was never
        awaited" warning when it is collected.
        """
        if len(self._tasks) >= self.max_pending:
            self._dropped += 1
            coro.close()
            if self._dropped == 1 or self._dropped % _WARNING_EVERY == 0:
                logger.warning(
                    f"{self.name} backlog at cap ({self.max_pending}); shed "
                    f"{self._dropped} task(s) so far"
                )
            return False
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._reap)
        return True

    def _reap(self, task: "asyncio.Task[Any]") -> None:
        """Done callback: drop the strong reference and retrieve the outcome."""
        self._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.warning(f"{self.name} task failed: {exc}")
