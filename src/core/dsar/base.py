"""
Base Collector Module

Provides the abstract base class for all domain-specific collectors with shared
database query helpers and serialization utilities.
"""

from src.core.security.hardening import require_identifier

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Protocol

from . import security
from .bounded import BoundedDatabase


class DatabaseProtocol(Protocol):
    """Protocol defining the database interface used by collectors."""

    def fetch_one(self, query: str, params: tuple = ()) -> Dict[str, Any] | None:
        """Fetch a single row."""
        ...

    def fetch_all(self, query: str, params: tuple = ()) -> List[Dict[str, Any]]:
        """Fetch all rows."""
        ...


class BaseCollector(ABC):
    """
    Abstract base class for all data collectors.

    Provides shared query helpers and serialization utilities.
    Each concrete collector implements the collect() method for its domain.
    """

    def __init__(
        self,
        db: DatabaseProtocol,
        max_rows: int | None = None,
    ) -> None:
        # SECURITY/SCALING: every read goes through a SQL-level LIMIT so a
        # subject with millions of rows in one table can never be fully
        # materialized before the export row cap applies. The post-collection
        # cap in ``bound_export_data`` stays as the fail-closed backstop.
        self._db = (
            db
            if isinstance(db, BoundedDatabase)
            else BoundedDatabase(
                db,
                security.MAX_EXPORT_ROWS_PER_CATEGORY if max_rows is None else max_rows,
            )
        )
        # Per-collector collection errors. A failed query must NEVER be
        # silently swallowed: it is logged at ERROR level here and
        # surfaced by DataCollector as an incomplete-export warning in
        # the export metadata so the compliance artifact honestly
        # declares which categories could not be collected.
        self.collection_errors: List[str] = []

    def consume_truncation(self) -> bool:
        """Whether a read hit the SQL row cap, clearing the latch.

        A capped read means the category is incomplete; DataCollector turns
        this into an incomplete-export warning so the artifact is withheld.
        """
        consumer = getattr(self._db, "consume_truncation", None)
        return bool(consumer()) if consumer is not None else False

    def record_error(self, detail: str) -> None:
        """Log a collection failure at ERROR level and record it.

        Recorded errors are surfaced in the export metadata as
        incomplete-export warnings (see ``DataCollector.collect_all``).
        """
        import utils.logger as logger

        logger.error(f"{type(self).__name__}: {detail}")
        self.collection_errors.append(detail)

    @abstractmethod
    def collect(self, user_id: int) -> Dict[str, Any]:
        """Collect all data for this domain for the given user."""
        ...

    def fetch_all(
        self, table: str, where: str, params: tuple = ()
    ) -> List[Dict[str, Any]]:
        """
        Fetch all rows from a table with a WHERE clause.

        Args:
            table: Table name
            where: WHERE clause (without 'WHERE')
            params: Query parameters

        Returns:
            List of dictionaries representing rows
        """
        query = f"SELECT * FROM {require_identifier(table, 'table name')} WHERE {where}"
        rows = self._db.fetch_all(query, params)
        return [dict(row) for row in rows]

    def fetch_one(
        self, table: str, where: str, params: tuple = ()
    ) -> Dict[str, Any] | None:
        """
        Fetch a single row from a table with a WHERE clause.

        Args:
            table: Table name
            where: WHERE clause (without 'WHERE')
            params: Query parameters

        Returns:
            Dictionary representing the row, or None if not found
        """
        query = f"SELECT * FROM {require_identifier(table, 'table name')} WHERE {where}"
        row = self._db.fetch_one(query, params)
        return dict(row) if row else None

    def serialize_rows(
        self, rows: List[Dict[str, Any]], redact_fields: List[str] | None = None
    ) -> List[Dict[str, Any]]:
        """
        Serialize rows with optional field redaction.

        Args:
            rows: List of row dictionaries
            redact_fields: Fields to redact (replace with "(encrypted)" or remove)

        Returns:
            List of serialized row dictionaries
        """
        if redact_fields is None:
            redact_fields = []

        result = []
        for row in rows:
            r = dict(row)
            for field in redact_fields:
                if field in r:
                    if r[field] and isinstance(r[field], str):
                        r[field] = "(encrypted)"
                    else:
                        del r[field]
            result.append(r)
        return result

    def serialize_row(
        self, row: Dict[str, Any], redact_fields: List[str] | None = None
    ) -> Dict[str, Any]:
        """
        Serialize a single row with optional field redaction.

        Args:
            row: Row dictionary
            redact_fields: Fields to redact

        Returns:
            Serialized row dictionary
        """
        rows = self.serialize_rows([row], redact_fields)
        return rows[0] if rows else {}
