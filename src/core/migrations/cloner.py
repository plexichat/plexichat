"""
Database Cloner - Utility for migrating data between different database engines.

This module provides the DataCloner class which handles copying data from
a source database (typically SQLite) to a target database (typically PostgreSQL)
while maintaining integrity, handling sequences, and coordinating with the
migration system.
"""

import hashlib
import os
import time
from typing import List, Dict, Any, Optional

import utils.logger as logger
from src.core.database import Database
from src.core.database.builder.sql_safety import (
    bounded_sql_int,
    sql_identifier,
    sql_placeholders,
)


def _db_identity(db: Database) -> tuple:
    """Return a comparable identity tuple for a database instance."""
    cfg = getattr(db, "config", None) or {}
    db_type = getattr(db, "type", None) or str(cfg.get("type", "unknown"))
    if db_type == "sqlite":
        # realpath, not abspath: clone_table() DELETEs every target row before
        # copying. A symlinked alias of the source file (e.g. a maintenance
        # symlink pointing at the live DB) would compare as a *different* path
        # under abspath and pass this guard, then clone against the very same
        # file and wipe the source. Resolve symlinks so aliases collapse to one
        # identity. (Hardlinks remain indistinguishable by path; operators must
        # not point a clone target at a hardlink of the live database.)
        path = os.path.realpath(os.path.expanduser(str(cfg.get("path", ""))))
        return ("sqlite", path)
    pg = cfg.get("postgres", {}) or {}
    return (
        "postgres",
        str(pg.get("host", "")),
        str(pg.get("port", "")),
        str(pg.get("dbname", "")),
    )


class DataCloner:
    """Handles cloning data from one database instance to another."""

    _MAX_BATCH_SIZE = 100_000

    @property
    def batch_size(self) -> int:
        return self._batch_size

    @batch_size.setter
    def batch_size(self, value) -> None:
        # A zero/negative batch makes the LIMIT/OFFSET clone loop spin forever
        # (SQLite reads a negative LIMIT as "unlimited"), and an enormous one
        # turns one execute_many into an unbounded single transaction.
        self._batch_size = bounded_sql_int(
            value, "batch_size", minimum=1, maximum=self._MAX_BATCH_SIZE
        )

    def __init__(self, source_db: Database, target_db: Database):
        """
        Initialize the cloner.

        Args:
            source_db: The database instance to copy data FROM
            target_db: The database instance to copy data TO

        Raises:
            ValueError: If target resolves to the SAME database as the source.
                clone_table deletes target rows before copying; running that
                against the live source would destroy production data.
        """
        if _db_identity(source_db) == _db_identity(target_db):
            raise ValueError(
                "DataCloner refused: target_db resolves to the same database "
                f"as source_db ({_db_identity(source_db)}). Check your config/"
                "environment - cloning with an identical target would destroy "
                "the source data."
            )
        self.source = source_db
        self.target = target_db
        self.batch_size = 1000

        # Internal state
        self._table_list: List[str] = []
        self._stats: Dict[str, Dict[str, Any]] = {}

    def validate_source_status(self) -> bool:
        """
        Validate the status of the source database.

        Ensures all migrations are applied and there are no failed migrations.

        Returns:
            True if source is ready for cloning
        """
        from . import get_status

        status = get_status(self.source)

        if status["pending_count"] > 0:
            logger.error(
                f"Source database has {status['pending_count']} pending migrations. Apply them first."
            )
            return False

        if status["failed_count"] > 0:
            logger.error(
                f"Source database has {status['failed_count']} failed migrations. Fix them first."
            )
            return False

        logger.info(
            f"Source database validated: {status['applied_count']} migrations applied."
        )
        return True

    def get_tables(self) -> List[str]:
        """
        Discover all user tables in the source database.

        Returns:
            List of table names
        """
        if self.source.type == "sqlite":
            rows = self.source.fetch_all(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
            # Filter out internal/tracking tables that shouldn't be cloned
            # directly or are handled specially. The migration tracking rows
            # (history/logs/override tokens) must never be overwritten by
            # source records: the target's freshly-created history would be
            # clobbered with the source's failed/running records.
            exclude = {
                "migration_lock",
                "migration_uptime",
                "migrations_history",
                "migration_logs",
                "emergency_override_tokens",
            }
            self._table_list = [
                row["name"] for row in rows if row["name"] not in exclude
            ]
        else:
            # Fallback for other source types if needed
            rows = self.source.fetch_all(
                "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"
            )
            self._table_list = [row["table_name"] for row in rows]

        logger.info(f"Discovered {len(self._table_list)} tables in source database.")
        return self._table_list

    def clone_table(self, table_name: str) -> Dict[str, Any]:
        """
        Clone a single table from source to target.

        Args:
            table_name: Name of the table to clone

        Returns:
            Stats for the cloning operation
        """
        # The table name is interpolated into PRAGMA/COUNT/DELETE/INSERT below,
        # none of which accept placeholders; the shared require_identifier rule
        # (via sql_identifier) refuses anything that is not a plain identifier
        # before it reaches the first statement.
        table_name = sql_identifier(table_name, "table name")
        start_time = time.time()
        logger.info(f"Cloning table: {table_name}")

        # 1. Get column information from source
        if self.source.type == "sqlite":
            # PRAGMA cannot take a placeholder; the name is validated and
            # backtick-quoted by the shared SQL helper.
            columns_info = self.source.fetch_all(
                f"PRAGMA table_info({sql_identifier(table_name, 'table name', quote='`')})"
            )
            column_names = [row["name"] for row in columns_info]
        else:
            # Postgres info_schema
            columns_info = self.source.fetch_all(
                "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
                (table_name,),
            )
            column_names = [row["column_name"] for row in columns_info]

        # Column names are quoted (not parameterized) in cols_str/order_col
        # below. A source schema carrying a backtick or quote in a column name
        # could otherwise break out of the quoting, so constrain them too.
        column_names = [sql_identifier(c, "column name") for c in column_names]

        if not column_names:
            logger.warning(f"No columns found for table {table_name}, skipping.")
            return {"rows": 0, "status": "skipped"}

        # 2. Count total rows
        count_row = self.source.fetch_one(f"SELECT COUNT(*) as count FROM {table_name}")
        total_rows = count_row["count"] if count_row else 0

        # Deterministic paging key: LIMIT/OFFSET without ORDER BY is
        # nondeterministic, so rows can be skipped or duplicated across
        # pages when the source changes mid-clone. Prefer ``id`` (present
        # on virtually every app table), falling back to the first column.
        order_key = "id" if "id" in column_names else column_names[0]
        order_quote = '"' if self.target.type == "postgres" else "`"
        order_col = sql_identifier(order_key, "order column", quote=order_quote)

        if total_rows == 0:
            logger.info(f"Table {table_name} is empty, skipping data copy.")
            return {"rows": 0, "status": "empty"}

        # 3. Truncate target table and copy data inside ONE transaction.
        # Previously the DELETE ran uncommitted/unwound: a failure mid-copy
        # left the target empty or partial with the old data already gone.
        # We use DELETE FROM instead of TRUNCATE for better cross-DB
        # compatibility and to handle FK constraints if they exist (though
        # we'll disable triggers). The transaction is only committed after
        # the copied row count is verified against the source count.
        self.target.begin_transaction()
        try:
            self.target.execute(f"DELETE FROM {table_name}")

            rows_copied = 0
            placeholders = sql_placeholders(len(column_names))
            quote = '"' if self.target.type == "postgres" else "`"
            cols_str = ", ".join(
                sql_identifier(c, "column name", quote=quote) for c in column_names
            )
            insert_sql = (
                f"INSERT INTO {table_name} ({cols_str}) VALUES ({placeholders})"
            )

            # Use a generator/offset approach for batching
            offset = 0
            while offset < total_rows:
                batch = self.source.fetch_all(
                    f"SELECT * FROM {table_name} ORDER BY {order_col} LIMIT ? OFFSET ?",
                    (self.batch_size, offset),
                )

                if not batch:
                    break

                # Convert rows to tuples in correct column order
                values = []
                for row in batch:
                    values.append(tuple(row[col] for col in column_names))

                self.target.execute_many(insert_sql, values)
                rows_copied += len(batch)
                offset += self.batch_size
                logger.debug(f"  Progress: {rows_copied}/{total_rows}")

            # Verify BEFORE commit: never leave a partially-copied table
            # committed while its prior contents are already deleted.
            target_count_row = self.target.fetch_one(
                f"SELECT COUNT(*) as count FROM {table_name}"
            )
            target_count = target_count_row["count"] if target_count_row else 0
            if target_count != total_rows:
                raise RuntimeError(
                    f"Clone verification failed for {table_name}: source has "
                    f"{total_rows} rows, target received {target_count}; "
                    "transaction rolled back"
                )
            # Commit the verified copy. Without this the transaction stayed
            # open after clone_table() returned: the next table's
            # begin_transaction() merely opened a nested savepoint, and the
            # eventual Database.close() rolled the whole chain back -- so a
            # "successful" clone silently lost every copied row (the sequence
            # reset below still took effect because setval is
            # non-transactional; PostgreSQL then handed out ids past data
            # that no longer existed).
            self.target.commit()
        except Exception:
            self.target.rollback()
            logger.error(f"Cloning table {table_name} failed; target rolled back")
            raise

        duration = time.time() - start_time
        logger.info(
            f"Successfully cloned {rows_copied} rows from {table_name} in {duration:.2f}s"
        )

        # 5. Reset sequence for PostgreSQL if it has a serial ID
        if self.target.type == "postgres" and "id" in column_names:
            try:
                # The table name is a *value* argument to pg_get_serial_sequence
                # and can be a bind parameter. Only the FROM-clause object name
                # must stay interpolated (identifiers cannot be bound).
                self.target.execute(
                    "SELECT setval(pg_get_serial_sequence(?, 'id'), "
                    f"COALESCE(MAX(id), 1)) FROM {table_name}",
                    (table_name,),
                )
                logger.debug(f"  Reset sequence for {table_name}.id")
            except Exception as e:
                # Table might not have a serial sequence on 'id'
                logger.debug(f"  Note: Could not reset sequence for {table_name}: {e}")

        stats = {"rows": rows_copied, "duration": duration, "status": "completed"}
        self._stats[table_name] = stats
        return stats

    def clone_all(self, tables: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Clone all specified tables.

        Args:
            tables: Optional list of tables to clone (defaults to all discovered)

        Returns:
            Summary of cloning results
        """
        if tables is None:
            tables = self.get_tables()

        start_time = time.time()
        logger.info(f"Starting cloning of {len(tables)} tables...")

        # For Postgres, we should disable triggers during mass insert for performance
        # and to avoid FK issues if we're not inserting in perfect dependency order.
        # ``session_replication_role`` requires superuser; a non-superuser clone
        # must not abort, so the SET is best-effort (FK checks simply stay
        # active and the table order governs dependency handling).
        self._replica_role_set = False
        if self.target.type == "postgres":
            try:
                self.target.execute("SET session_replication_role = 'replica';")
                self._replica_role_set = True
            except Exception as e:
                logger.warning(
                    "Could not set session_replication_role (non-superuser?): %s. "
                    "Cloning with FK checks active.",
                    e,
                )

        try:
            for table in tables:
                self.clone_table(table)
        finally:
            if self.target.type == "postgres" and self._replica_role_set:
                try:
                    self.target.execute("SET session_replication_role = 'origin';")
                except Exception as e:
                    logger.warning("Failed to restore session_replication_role: %s", e)

        # Specialized module initialization
        self._initialize_postgres_modules()

        total_duration = time.time() - start_time
        total_rows = sum(s["rows"] for s in self._stats.values())

        summary = {
            "success": True,
            "table_count": len(self._stats),
            "total_rows": total_rows,
            "duration": total_duration,
            "tables": self._stats,
        }

        logger.info(
            f"Cloning complete. {total_rows} total rows across {len(self._stats)} tables in {total_duration:.2f}s"
        )
        return summary

    def _initialize_postgres_modules(self):
        """Perform engine-specific initialization for modules like search."""
        if self.target.type != "postgres":
            return

        logger.info("Performing PostgreSQL-specific module initialization...")

        # 1. Search Indexer
        try:
            from src.core.search.indexer.postgres import PostgresIndexer

            indexer = PostgresIndexer(self.target)
            indexer.initialize()
            logger.info(
                "  PostgreSQL search indexer initialized (triggers and indexes created)"
            )
        except Exception as e:
            logger.error(f"  Failed to initialize search indexer: {e}")

        # 2. Voice settings (if applicable)
        # Any other modules that have custom initialization logic should go here

    def _quote_ident(self, ident: str) -> str:
        """Quote a validated identifier for the target dialect.

        Retained for callers outside this module; internally SQL construction
        uses ``sql_identifier`` directly so the validation is visible at the
        point of interpolation.
        """
        quote = '"' if self.target.type == "postgres" else "`"
        return sql_identifier(ident, "identifier", quote=quote)

    def _content_signature(self, db, table: str, limit: int = 50_000) -> Optional[str]:
        """Deterministic digest of up to ``limit`` rows in key order.

        Row counts alone cannot catch content drift - SQLite's dynamic
        typing can land TEXT values lossily while counts still match - so
        verification hashes normalized values too. The digest is bounded
        (first 50k rows by default) to keep huge tables cheap.

        Returns None when the table is empty (an empty table matches any
        empty table).
        """
        table = sql_identifier(table, "table name")
        first = db.fetch_one(f"SELECT * FROM {table} LIMIT 1")
        if not first:
            return None
        column_names = list(first.keys())
        order_key = "id" if "id" in column_names else column_names[0]
        quote = '"' if db.type == "postgres" else "`"
        order_col = sql_identifier(order_key, "order column", quote=quote)
        digest = hashlib.sha256()
        seen = 0
        offset = 0
        while seen < limit:
            batch = db.fetch_all(
                f"SELECT * FROM {table} ORDER BY {order_col} LIMIT ? OFFSET ?",
                (1000, offset),
            )
            if not batch:
                break
            for row in batch:
                if seen >= limit:
                    break
                digest.update(
                    repr(tuple(row[c] for c in column_names)).encode("utf-8", "replace")
                )
                seen += 1
            offset += 1000
        return digest.hexdigest()

    def verify_counts(self) -> Dict[str, Any]:
        """
        Verify that row counts (and content) match between source and target.

        Each table's row count is compared in full; additionally the first
        ``_content_signature`` rows are hashed on both sides so lossy value
        landing (SQLite dynamic typing) cannot pass a count-only check.

        Returns:
            Verification results
        """
        logger.info("Verifying row counts and content...")
        mismatches = []
        verified_count = 0

        for table in self._stats.keys():
            table = sql_identifier(table, "table name")
            s_count = self.source.fetch_one(f"SELECT COUNT(*) as count FROM {table}")[
                "count"
            ]
            t_count = self.target.fetch_one(f"SELECT COUNT(*) as count FROM {table}")[
                "count"
            ]
            s_sig = self._content_signature(self.source, table)
            t_sig = self._content_signature(self.target, table)

            if s_count != t_count or s_sig != t_sig:
                mismatches.append(
                    {
                        "table": table,
                        "source": s_count,
                        "target": t_count,
                        "content_match": s_sig == t_sig,
                    }
                )
            else:
                verified_count += 1

        result = {
            "valid": len(mismatches) == 0,
            "verified_count": verified_count,
            "mismatch_count": len(mismatches),
            "mismatches": mismatches,
        }

        if result["valid"]:
            logger.info(f"Verification SUCCESS: All {verified_count} tables match.")
        else:
            logger.error(
                f"Verification FAILED: {len(mismatches)} tables have mismatches!"
            )
            for m in mismatches:
                logger.error(
                    f"  {m['table']}: Source={m['source']}, Target={m['target']}, "
                    f"content_match={m.get('content_match')}"
                )

        return result
