from typing import Any, Protocol

import utils.logger as logger


class _DatabaseTransactionProtocol(Protocol):
    type: str
    engine: Any
    _pool: Any

    @property
    def transaction_depth(self) -> int: ...

    @transaction_depth.setter
    def transaction_depth(self, value: int) -> None: ...

    @property
    def in_transaction(self) -> bool: ...

    @in_transaction.setter
    def in_transaction(self, value: bool) -> None: ...

    def _get_conn(self) -> Any: ...

    def _invalidate_query_cache(self) -> None: ...

    def _touch_pool(self, conn: Any, in_transaction: bool = False) -> None: ...

    def _is_no_transaction(self, e: Exception) -> bool: ...

    def _release_conn(self) -> None: ...

    def _end_transaction(self, conn: Any, *, abort: bool = False) -> None: ...

    def _discard_transaction_connection(self, conn: Any) -> None: ...


class DatabaseTransactionMixin:
    def _invalidate_query_cache(self) -> None:
        try:
            cache = getattr(self, "_query_cache", None)
            lock = getattr(self, "_query_cache_lock", None)
            if isinstance(cache, dict) and lock is not None:
                with lock:
                    cache.clear()
        except Exception:
            return

    def begin_transaction(self: _DatabaseTransactionProtocol) -> None:
        self._invalidate_query_cache()
        conn = self._get_conn()
        if self.transaction_depth == 0:
            if self.type == "sqlite":
                # IMMEDIATE takes the write lock at BEGIN, where the busy
                # handler (busy_timeout) applies. A deferred BEGIN that reads
                # first and writes later cannot upgrade its snapshot once a
                # sibling writer has committed: SQLite returns SQLITE_BUSY
                # immediately and never invokes the busy handler, so even a
                # 5s busy_timeout could not save such a transaction.
                try:
                    conn.execute("BEGIN IMMEDIATE")
                except Exception:
                    # A failed BEGIN opened no transaction; hand the pooled
                    # connection back instead of pinning it to this thread.
                    self._release_conn()
                    raise
            self.in_transaction = True
            self.transaction_depth = 1
            # Protect the just-opened transaction from idle reclaim even if it
            # pauses between BEGIN and its first statement. ``_touch_pool`` is
            # exception-safe and a no-op for non-SQLite pools.
            self._touch_pool(conn, in_transaction=True)
            return

        # Nested transaction. Publish the new depth only AFTER the savepoint
        # exists: if SAVEPOINT fails (an aborted PostgreSQL transaction, a
        # disk I/O error, a lost connection) an incremented depth claims a
        # savepoint that is not there. The caller's rollback would then target
        # the phantom savepoint, raise "no such savepoint" -- masking the
        # original error -- and leave the connection checked out with
        # transaction markers nobody owns any more.
        next_depth = self.transaction_depth + 1
        cursor = conn.cursor()
        try:
            cursor.execute(f"SAVEPOINT sp_{next_depth}")
        finally:
            cursor.close()
        self.transaction_depth = next_depth

    def _is_no_transaction(self, e: Exception) -> bool:
        err_str = str(e).lower()
        return (
            "cannot commit" in err_str
            or "cannot rollback" in err_str
            or "no transaction" in err_str
        )

    def _discard_transaction_connection(
        self: _DatabaseTransactionProtocol, conn: Any
    ) -> None:
        """Force-close ``conn`` and drop it from pool accounting.

        Used only when a COMMIT/ROLLBACK failed and the driver still reports an
        open transaction. Handing such a connection to another worker would let
        it inherit (and possibly commit) work from the failed transaction;
        force-closing releases the pool slot instead of leaking it.
        """
        engine = getattr(self, "engine", None)
        if engine is None:
            return
        pool = getattr(self, "_pool", None)
        try:
            engine.close_connection(conn, pool, {"close": True})
        except Exception as discard_error:
            logger.debug(
                f"transaction cleanup connection discard failed: {discard_error}"
            )

    def _end_transaction(
        self: _DatabaseTransactionProtocol, conn: Any, *, abort: bool = False
    ) -> None:
        """Clear transaction state and hand ``conn`` back to the pool.

        Called on *every* outermost commit/rollback exit path — success, the
        terminal ``no transaction is active`` case, and unexpected failures —
        so a failed COMMIT/ROLLBACK can never leave the connection checked out
        and flagged ``in_transaction`` in the pool. Two such failures per
        worker were enough to pin a cores-sized pool under concurrent load.
        Never raises, so the original commit/rollback error is propagated
        unchanged instead of being masked by cleanup.
        """
        try:
            if abort:
                # A COMMIT that failed for an unexpected reason may have left
                # the transaction open. Abort it before releasing so the next
                # borrower cannot inherit the failed work.
                try:
                    conn.rollback()
                except Exception:
                    pass
            self.transaction_depth = 0
            self.in_transaction = False
            self._touch_pool(conn, in_transaction=False)
            # If the driver still reports an open transaction (a failed
            # COMMIT/ROLLBACK), do not return it to the pool.
            if getattr(conn, "in_transaction", False):
                self._discard_transaction_connection(conn)
            self._release_conn()
        except Exception as cleanup_error:
            logger.debug(f"transaction cleanup failed: {cleanup_error}")

    def commit(self: _DatabaseTransactionProtocol) -> None:
        self._invalidate_query_cache()
        conn = self._get_conn()
        if self.transaction_depth > 1:
            cursor = conn.cursor()
            try:
                cursor.execute(f"RELEASE SAVEPOINT sp_{self.transaction_depth}")
                cursor.close()
            except Exception as e:
                logger.warning(
                    f"Savepoint release failed: {e}, rolling back entire transaction"
                )
                try:
                    cursor.close()
                except Exception:
                    pass
                # The failed savepoint aborted the whole chain. Abort the
                # outer transaction and unwind the markers/connection without
                # ever raising: a failing conn.rollback() must not replace the
                # RELEASE error, and this path must not strand a checked-out
                # connection (marked in_transaction) until the idle reaper
                # reclaims it. _end_transaction discards the connection if the
                # abort leaves the driver in an open transaction.
                self._end_transaction(conn, abort=True)
                raise

            self.transaction_depth -= 1
            return

        if self.transaction_depth == 1:
            unexpected_failure = False
            try:
                if self.type == "sqlite":
                    try:
                        conn.execute("COMMIT")
                    except Exception as e:
                        if not self._is_no_transaction(e):
                            raise
                else:
                    conn.commit()
            except Exception:
                unexpected_failure = True
                raise
            finally:
                # Always unwind markers and return the connection — including
                # the "no transaction is active" and unexpected-error paths,
                # which previously returned/raised with the connection still
                # pinned and marked in_transaction in the pool.
                self._end_transaction(conn, abort=unexpected_failure)
        elif self.transaction_depth == 0:
            pass
        else:
            conn.commit()

    def rollback(self: _DatabaseTransactionProtocol) -> None:
        self._invalidate_query_cache()
        conn = self._get_conn()
        if self.transaction_depth > 0:
            # Nested rollback: undo only the innermost savepoint so the
            # enclosing transaction remains intact (standard savepoint
            # semantics). A full-chain rollback only happens when the
            # outermost transaction is rolled back.
            if self.transaction_depth > 1:
                cursor = conn.cursor()
                try:
                    cursor.execute(f"ROLLBACK TO SAVEPOINT sp_{self.transaction_depth}")
                except Exception as e:
                    if self._is_no_transaction(e):
                        # Savepoint already gone (e.g. failed transaction) —
                        # fall back to aborting the whole chain. _end_transaction
                        # never raises: a failing conn.rollback() must not
                        # replace the error that aborted the transaction, and
                        # the connection must be unwound either way (discarded
                        # if the abort leaves the driver in an open transaction).
                        self._end_transaction(conn, abort=True)
                        return
                    raise
                finally:
                    cursor.close()
                self.transaction_depth -= 1
                return

            try:
                if self.type == "sqlite":
                    try:
                        conn.execute("ROLLBACK")
                    except Exception as e:
                        if not self._is_no_transaction(e):
                            raise
                else:
                    conn.rollback()
            finally:
                # Always unwind markers and return the connection — including
                # the "no transaction is active" and failed-ROLLBACK paths,
                # which previously returned/raised with the connection pinned.
                self._end_transaction(conn)
        else:
            conn.rollback()
            self.in_transaction = False
            # Keep the pool's transaction marker in sync even when rollback is
            # called with no active transaction (e.g. after an earlier error
            # already unwound the depth).
            self._touch_pool(conn, in_transaction=False)
