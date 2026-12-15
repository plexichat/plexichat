"""
Cache utilities - Provides specialized collection types for caching.
"""

import math
from collections import OrderedDict
from typing import Any

#: Default cap charged for absent / garbage / non-finite / overflow sizes.
#: Matches the default every ``cache_max_items`` call site already used.
DEFAULT_MAX_SIZE = 1000
#: Overflow ceiling for the configurable cap: finite-but-absurd sizes
#: (``1e308``, ``10**15``) are ``inf`` for every practical purpose --
#: ``len(self) > 10**15`` never fires, so the cache never evicts and
#: grows without bound exactly as with ``inf``. Values above this
#: ceiling charge ``DEFAULT_MAX_SIZE`` instead of being honoured.
CEILING_MAX_SIZE = 4096


def _fail_safe_max_size(raw: Any) -> int:
    """Resolve a ``CappedDict`` size cap without crashing or disabling it.

    Absent / null / garbage / bool / non-finite values charge the sane
    default instead of reaching ``len(...) > max_size`` raw -- a garbage
    string or ``None`` raised ``TypeError`` on every cache store, and
    ``inf``/``nan`` (nor a finite size above ``CEILING_MAX_SIZE``) never
    evicted, unbounding the process-local caches' memory. A finite
    value at or below the ceiling is honoured as written, including
    ``<= 0`` -- every store then evicts immediately, the explicit
    cache opt-out in the safe direction. Mirrors the search
    result-cache fail-safe in ``_fail_safe_max_entries``.
    """
    if raw is None or type(raw) is bool:
        return DEFAULT_MAX_SIZE
    try:
        parsed = float(raw)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_MAX_SIZE
    if not math.isfinite(parsed) or parsed > CEILING_MAX_SIZE:
        return DEFAULT_MAX_SIZE
    return int(parsed)


def _close_connection(value: Any) -> None:
    """Try to close a database connection if the value holds one.

    This prevents ResourceWarning when cached values holding sqlite3.Connection
    objects are garbage collected without being properly closed.
    """
    if value is None:
        return
    # Handle (value, expires) tuples from messaging cache
    if isinstance(value, tuple) and len(value) >= 1:
        value = value[0]
    # Only sqlite connections need explicit cleanup here. Avoid invoking
    # arbitrary user-provided close methods stored in the cache.
    try:
        import sqlite3

        if isinstance(value, sqlite3.Connection):
            value.close()
    except Exception as close_error:
        # Closing a connection during interpreter/manager teardown is
        # best-effort; surface why it failed instead of ignoring it.
        import utils.logger as logger

        logger.debug(f"database collection close failed: {close_error}")


class CappedDict(OrderedDict):
    """
    A dictionary with a maximum size, evicting the oldest items (LRU-ish)
    when the limit is reached.
    """

    def __init__(self, max_size: int = DEFAULT_MAX_SIZE, *args, **kwargs):
        self.max_size = _fail_safe_max_size(max_size)
        super().__init__(*args, **kwargs)

    def __setitem__(self, key: Any, value: Any):
        if key in self:
            self.move_to_end(key)
        super().__setitem__(key, value)
        if len(self) > self.max_size:
            self.popitem(last=False)

    def popitem(self, last: bool = True) -> tuple:
        """Remove and return an item, closing any database connections."""
        key, value = super().popitem(last=last)
        _close_connection(value)
        return key, value

    def update_max_size(self, max_size: int):
        """Update the maximum size and trim if necessary."""
        self.max_size = _fail_safe_max_size(max_size)
        while len(self) > self.max_size:
            self.popitem(last=False)
