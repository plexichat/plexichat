"""
Base query classes for the type-safe SQL query builder.

Provides the foundational Query ABC and TableQuery intermediate class.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Type, TypeVar

from pydantic import BaseModel, ValidationError

import utils.logger as logger
from utils.logger import sanitize_data
from src.core.security.hardening import HardeningViolation
from src.core.telemetry.scrubbing import redact_secrets

from .protocol import QueryBuilderProtocol
from .sql_safety import sql_identifier

T = TypeVar("T", bound=BaseModel)

if TYPE_CHECKING:
    from .delete import DeleteQuery
    from .insert import InsertQuery
    from .schema_registry import SchemaRegistry
    from .select import SelectQuery
    from .update import UpdateQuery


class QueryBuilderException(Exception):
    """Base exception for query builder errors."""

    pass


class SQLInjectionError(QueryBuilderException):
    """Raised when potentially malicious SQL is detected."""

    pass


class SchemaValidationError(QueryBuilderException):
    """Raised when table or column validation fails."""

    pass


class ValidationModelError(QueryBuilderException):
    """Raised when Pydantic validation fails."""

    pass


@dataclass
class Parameter:
    """Represents a query parameter for safe value passing."""

    value: Any

    def __repr__(self):
        return f"Parameter({self.value!r})"


class Query(ABC, QueryBuilderProtocol):
    """Base class for all query builders."""

    def __init__(self, connection: Any, db_type: str = "sqlite"):
        """Initialize query builder.

        Args:
            connection: Database connection object
            db_type: Database type ("sqlite" or "postgres")
        """
        self.connection = connection
        self.db_type = db_type
        # Optional back-reference to the owning Database facade so write
        # queries can invalidate its internal query-result cache exactly
        # like ``Database.execute()`` does. Set by ``QueryBuilder``.
        self.database: Any = None
        self._validation_model: Optional[Type[BaseModel]] = None
        self._sql = ""
        self._params: List[Parameter] = []

    def _invalidate_database_query_cache(self) -> None:
        """Clear the Database facade's query-result cache after a write.

        Builder writes run on the raw thread-local connection and would
        otherwise leave stale fetch_one/fetch_all results cached for up to
        ``_query_cache_ttl`` (read-your-write violation).
        """
        invalidator = getattr(self.database, "_invalidate_query_cache", None)
        if callable(invalidator):
            invalidator()

    def _should_autocommit(self) -> bool:
        """Whether a builder write should commit (and roll back) locally.

        A write executed inside ``db.begin_transaction()`` must not commit
        the enclosing transaction early, or a later ``rollback()`` can no
        longer undo it. This mirrors the guard in ``Database.execute()``
        (``core/execution.py``: ``if auto_commit and not self.in_transaction``).
        Standalone builder usage has no facade back-reference and keeps the
        historical auto-commit behaviour.
        """
        db = self.database
        if db is None:
            return True
        return not bool(getattr(db, "in_transaction", False))

    @abstractmethod
    def build(self) -> tuple[str, list]:
        """Build the SQL query and return (sql, params)."""
        pass

    def _validate_identifier(
        self, identifier: str, identifier_type: str = "column"
    ) -> str:
        """Validate and sanitize an identifier (table or column name).

        Delegates to the shared :func:`require_identifier` rule (via
        ``sql_identifier``) so the builder cannot drift from the rule every
        other SQL call site uses.  ``SQLInjectionError`` is kept as the public
        exception type so existing callers/handlers are unaffected.
        """
        try:
            return sql_identifier(identifier, identifier_type)
        except HardeningViolation as exc:
            raise SQLInjectionError(
                f"Invalid {identifier_type} name: {identifier}"
            ) from exc

    def _validate_identifiers_list(
        self, identifiers: List[str], identifier_type: str = "column"
    ) -> List[str]:
        """Validate multiple identifiers."""
        return [
            self._validate_identifier(ident, identifier_type) for ident in identifiers
        ]

    def validate(self, model: Type[T]) -> "Query":
        """Set validation model for data validation before execution."""
        if not issubclass(model, BaseModel):
            raise ValueError(
                f"Validation model must be a Pydantic BaseModel, got {type(model)}"
            )
        self._validation_model = model
        return self

    def _validated_data(self, model: Type[T], data: Dict[str, Any]) -> Dict[str, Any]:
        """Validate ``data`` against ``model`` and return the validated values.

        ``model(**data)`` alone is not a safe gate for values that are about to
        become SQL:

        * Pydantic ignores unknown keys by default, so a key the model never
          declared would pass validation yet still be written to the statement
          by ``build()`` (which uses the original dict). Unknown keys are
          refused here rather than silently trusted.
        * The validated model must be the source of truth. Before-validators and
          field coercion (e.g. ``EmailStr`` normalization, numeric bounds) were
          previously thrown away because the original, unvalidated dict was
          executed. Only fields the caller actually supplied are returned, so
          model defaults cannot silently turn into SQL assignments.
        """
        try:
            validated = model(**data)
        except ValidationError as exc:
            raise ValidationModelError(f"Validation failed: {exc}") from exc

        # Accept field names and any declared (validation) aliases so a model
        # using aliases is not falsely rejected. Anything else is an
        # unvalidated key and must never reach the generated SQL.
        declared = set()
        for name, field in model.model_fields.items():
            declared.add(name)
            if field.alias:
                declared.add(field.alias)
            if field.validation_alias and isinstance(field.validation_alias, str):
                declared.add(field.validation_alias)
        extra = [str(key) for key in data if key not in declared]
        if extra:
            raise ValidationModelError(
                "Validation failed: unexpected field(s): " + ", ".join(sorted(extra))
            )

        return validated.model_dump(exclude_unset=True)

    def execute(self) -> Any:
        """Execute the query and return results."""
        # Imported here (not at module level) to avoid a circular import:
        # select.py imports from this module.
        from .select import SelectQuery

        sql, params = self.build()

        # Sanitize params for logging only when a DEBUG record will actually be
        # emitted. This base executor serves UPDATE and DELETE, whose params
        # are a bare list of bound values with no column names attached, so the
        # shared sanitizer's sensitive-key rules cannot fire and credentials in
        # a bound value reached the debug log. Apply the canonical recursive
        # redactor to the values too (the INSERT path logs a column-keyed dict
        # and is already covered by sanitize_data()). Building that redacted
        # copy on every query was pure overhead while DEBUG was off: guard it
        # with isEnabledFor and pass the values as lazy %-style logger args so
        # the rendered message stays byte-for-byte identical.
        if logging.getLogger("AppLogger").isEnabledFor(logging.DEBUG):
            sanitized_params = redact_secrets(
                [
                    sanitize_data(p.value if isinstance(p, Parameter) else p)
                    for p in params
                ]
            )
            logger.debug("Executing query: %s with params: %s", sql, sanitized_params)

        try:
            if self.db_type == "sqlite":
                cursor = self.connection.cursor()
                param_values = [
                    p.value if isinstance(p, Parameter) else p for p in params
                ]
                cursor.execute(sql, param_values)

                if isinstance(self, SelectQuery):  # Forward reference
                    results = cursor.fetchall()
                    logger.debug(f"Query returned {len(results)} rows")
                    return results
                else:
                    if self._should_autocommit():
                        self.connection.commit()
                    row_count = cursor.rowcount
                    logger.debug(f"Query affected {row_count} rows")
                    cursor.close()
                    self._invalidate_database_query_cache()
                    return row_count
            else:  # postgres
                cursor = self.connection.cursor()
                try:
                    param_values = [
                        p.value if isinstance(p, Parameter) else p for p in params
                    ]
                    from .. import dialect

                    pg_sql = dialect.convert_placeholders(sql, self.db_type)
                    cursor.execute(pg_sql, param_values)

                    if isinstance(self, SelectQuery):
                        results = cursor.fetchall()
                        logger.debug(f"Query returned {len(results)} rows")
                        return results
                    else:
                        row_count = cursor.rowcount
                        if self._should_autocommit():
                            self.connection.commit()
                        logger.debug(f"Query affected {row_count} rows")
                        self._invalidate_database_query_cache()
                        return row_count
                finally:
                    cursor.close()
        except Exception as e:
            logger.error(f"Query execution failed: {str(e)}")
            # Only roll back when the builder owns the transaction; inside an
            # enclosing transaction the caller decides whether to abort.
            if self._should_autocommit():
                try:
                    self.connection.rollback()
                except Exception as rollback_error:
                    # The original statement error is what the caller must see;
                    # a failed rollback is reported here instead of replacing it.
                    logger.debug(
                        f"builder rollback after error failed: {rollback_error}"
                    )
            raise


class TableQuery(Query):
    """Intermediate query class that represents a table selection."""

    def __init__(
        self,
        connection: Any,
        table_name: str,
        db_type: str = "sqlite",
        schema_registry: Optional["SchemaRegistry"] = None,
    ):
        super().__init__(connection, db_type)
        self.table_name = self._validate_identifier(table_name, "table")
        self.schema_registry = schema_registry

    def insert(self, data: Dict[str, Any]) -> "InsertQuery":
        """Start building an INSERT query."""
        from .insert import InsertQuery

        if not isinstance(data, dict):
            raise ValueError(f"Data must be a dictionary, got {type(data)}")
        if not data:
            raise ValueError("Insert data cannot be empty")

        query = InsertQuery(
            self.connection, self.table_name, data, self.db_type, self.schema_registry
        )
        query.database = self.database
        return query

    def select(self, columns: Optional[List[str]] = None) -> "SelectQuery":
        """Start building a SELECT query."""
        from .select import SelectQuery

        query = SelectQuery(
            self.connection,
            self.table_name,
            columns,
            self.db_type,
            self.schema_registry,
        )
        query.database = self.database
        return query

    def update(self, data: Dict[str, Any]) -> "UpdateQuery":
        """Start building an UPDATE query."""
        from .update import UpdateQuery

        if not isinstance(data, dict):
            raise ValueError(f"Data must be a dictionary, got {type(data)}")
        if not data:
            raise ValueError("Update data cannot be empty")

        query = UpdateQuery(
            self.connection, self.table_name, data, self.db_type, self.schema_registry
        )
        query.database = self.database
        return query

    def delete(self) -> "DeleteQuery":
        """Start building a DELETE query."""
        from .delete import DeleteQuery

        query = DeleteQuery(
            self.connection, self.table_name, self.db_type, self.schema_registry
        )
        query.database = self.database
        return query

    def build(self) -> tuple[str, list]:
        """Not implemented for TableQuery."""
        raise NotImplementedError(
            "TableQuery cannot be executed directly. Use insert(), select(), update(), or delete()."
        )
