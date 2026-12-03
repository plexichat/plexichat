"""
Command registry - Command registration and management.
"""

import time
import json
from typing import Optional, List, Dict, Any

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

from ..models import Command, CommandType
from ..exceptions import (
    CommandNotFoundError,
    CommandLimitError,
    CommandValidationError,
    ApplicationNotFoundError,
)
from .validation import validate_command, validate_command_update
from .options import options_from_dict


# One statement re-checks the per-application command cap at the instant of the
# insert. The old flow ran a separate ``SELECT COUNT(*)`` for
# ``max_commands_per_app`` and only then issued a separate bare ``INSERT``. The
# UNIQUE(application_id, name, server_id) constraint closes only the duplicate
# NAME race: two concurrent registrations with different names could both read
# a below-cap count and both insert, pushing an application past its command
# quota (a TOCTOU bypass). The guard subquery sees the table state *before* the
# new row exists, so exactly the callers that still fit get a row and
# ``rowcount == 0`` is an authoritative "limit reached" signal. SQLite serialises
# this single statement with its write lock; PostgreSQL needs the advisory xact
# lock in ``register_command`` because READ COMMITTED would let two statements
# both see a stale count.
_ATOMIC_GLOBAL_COMMAND_INSERT_SQL = """
INSERT INTO app_commands
    (id, application_id, name, description, command_type, server_id,
     options, default_member_permissions, dm_permission, nsfw,
     version, created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM app_commands
       WHERE application_id = ? AND server_id IS NULL) < ?
"""

_ATOMIC_GUILD_COMMAND_INSERT_SQL = """
INSERT INTO app_commands
    (id, application_id, name, description, command_type, server_id,
     options, default_member_permissions, dm_permission, nsfw,
     version, created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM app_commands
       WHERE application_id = ? AND server_id = ?) < ?
"""


class CommandRegistry:
    """Handles command registration and management."""

    def __init__(self, db, config: Dict[str, Any]):
        """
        Initialize command registry.

        Args:
            db: Database instance
            config: Command configuration
        """
        self._db = db
        self._config = config

    def _current_time(self) -> int:
        """Get current Unix timestamp."""
        return int(time.time() * 1000)

    def register_command(
        self,
        application_id: int,
        name: str,
        description: str,
        command_type: CommandType = CommandType.CHAT_INPUT,
        server_id: Optional[int] = None,
        options: Optional[List[Dict[str, Any]]] = None,
        default_member_permissions: Optional[str] = None,
        dm_permission: bool = True,
        nsfw: bool = False,
    ) -> Command:
        """
        Register a new command.

        Args:
            application_id: Application ID
            name: Command name
            description: Command description
            command_type: Type of command
            server_id: Server ID for guild commands (None for global)
            options: Command options
            default_member_permissions: Default permissions required
            dm_permission: Whether command works in DMs
            nsfw: Whether command is NSFW

        Returns:
            Registered Command

        Raises:
            ApplicationNotFoundError: Application not found
            CommandLimitError: Command limit reached
            CommandValidationError: Invalid command data
        """
        app = self._db.fetch_one(
            "SELECT id FROM app_applications WHERE id = ?", (application_id,)
        )
        if not app:
            raise ApplicationNotFoundError("Application not found")

        command_data = {
            "name": name,
            "description": description,
            "command_type": command_type,
            "options": options or [],
            "default_member_permissions": default_member_permissions,
        }

        valid, issues = validate_command(command_data)
        if not valid:
            raise CommandValidationError("Command validation failed", issues)

        max_commands = self._config.get("max_commands_per_app", 100)
        if server_id:
            count = self._db.fetch_one(
                """SELECT COUNT(*) as count FROM app_commands
                   WHERE application_id = ? AND server_id = ?""",
                (application_id, server_id),
            )
        else:
            count = self._db.fetch_one(
                """SELECT COUNT(*) as count FROM app_commands
                   WHERE application_id = ? AND server_id IS NULL""",
                (application_id,),
            )

        current = count["count"] if count else 0
        if current >= max_commands:
            raise CommandLimitError(
                f"Maximum of {max_commands} commands per application",
                max_commands,
                current,
            )

        # SECURITY: context-menu commands (USER/MESSAGE) should preserve
        # their original casing for display; CHAT_INPUT names are
        # lowercased per Discord convention.
        if command_type in (CommandType.USER, CommandType.MESSAGE):
            stored_name = name
        else:
            stored_name = name.lower()

        # SECURITY: duplicate check + insert wrapped in a single
        # transactional attempt.  We rely on the UNIQUE constraint
        # (application_id, name, server_id) as the primary guard and
        # catch the DB-level integrity error to close the TOCTOU race
        # between the pre-check SELECT and the INSERT.
        command_id = generate_snowflake_id()
        now = self._current_time()

        options_json = json.dumps(options or [])

        # The COUNT read above is only a fast-fail: two concurrent registrations
        # can both observe a free slot. The guarded INSERT below is what actually
        # enforces the cap at write time. Serialise per application on PostgreSQL
        # (namespace 151 stays disjoint from every other quota lock namespace;
        # masking to 30 bits keeps the second key in signed int4 range).
        insert_params = (
            command_id,
            application_id,
            stored_name,
            description,
            command_type.value
            if isinstance(command_type, CommandType)
            else command_type,
            server_id,
            options_json,
            default_member_permissions,
            1 if dm_permission else 0,
            1 if nsfw else 0,
            1,
            now,
            now,
        )
        if server_id is None:
            atomic_sql = _ATOMIC_GLOBAL_COMMAND_INSERT_SQL
            guard_params = (application_id, max_commands)
        else:
            atomic_sql = _ATOMIC_GUILD_COMMAND_INSERT_SQL
            guard_params = (application_id, server_id, max_commands)

        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (151, int(application_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()
            try:
                cursor = self._db.execute(atomic_sql, insert_params + guard_params)
            except Exception as exc:
                # SQLite/Postgres UNIQUE violation surfaces as an integrity
                # error (duplicate NAME); any other exception re-raises.
                msg = str(exc).lower()
                if "unique" in msg or "duplicate" in msg:
                    raise CommandValidationError(
                        "Command with this name already exists",
                        ["Duplicate command name"],
                    ) from exc
                raise
            # rowcount 0 means the count guard found the application already at
            # (or over) its cap at insert time -- a concurrent registration won
            # the race. Roll back and surface the same quota error the advisory
            # check would have raised, re-reading the real count (AS c, never
            # mistaken for the stale advisory read) for the message.
            if getattr(cursor, "rowcount", 0) == 0:
                if server_id is None:
                    real_row = self._db.fetch_one(
                        "SELECT COUNT(*) AS c FROM app_commands "
                        "WHERE application_id = ? AND server_id IS NULL",
                        (application_id,),
                    )
                else:
                    real_row = self._db.fetch_one(
                        "SELECT COUNT(*) AS c FROM app_commands "
                        "WHERE application_id = ? AND server_id = ?",
                        (application_id, server_id),
                    )
                real_count = real_row["c"] if real_row else max_commands
                raise CommandLimitError(
                    f"Maximum of {max_commands} commands per application",
                    max_commands,
                    real_count,
                )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        logger.info(f"Command registered: {stored_name} for app {application_id}")

        result = self.get_command(command_id)
        if result is None:
            raise CommandNotFoundError(
                f"Command {command_id} not found after registration"
            )
        return result

    def get_command(self, command_id: int) -> Optional[Command]:
        """
        Get a command by ID.

        Args:
            command_id: Command ID

        Returns:
            Command or None
        """
        row = self._db.fetch_one(
            """SELECT id, application_id, name, description, command_type,
                      server_id, options, default_member_permissions,
                      dm_permission, nsfw, version, created_at, updated_at
               FROM app_commands WHERE id = ?""",
            (command_id,),
        )

        if not row:
            return None

        return self._row_to_command(row)

    def get_commands(
        self,
        application_id: int,
        server_id: Optional[int] = None,
        include_global: bool = True,
    ) -> List[Command]:
        """
        Get commands for an application.

        Args:
            application_id: Application ID
            server_id: Server ID to filter by
            include_global: Include global commands when server_id is set

        Returns:
            List of Commands
        """
        if server_id is None:
            rows = self._db.fetch_all(
                """SELECT id, application_id, name, description, command_type,
                          server_id, options, default_member_permissions,
                          dm_permission, nsfw, version, created_at, updated_at
                   FROM app_commands
                   WHERE application_id = ? AND server_id IS NULL
                   ORDER BY name""",
                (application_id,),
            )
        elif include_global:
            rows = self._db.fetch_all(
                """SELECT id, application_id, name, description, command_type,
                          server_id, options, default_member_permissions,
                          dm_permission, nsfw, version, created_at, updated_at
                   FROM app_commands
                   WHERE application_id = ? AND (server_id IS NULL OR server_id = ?)
                   ORDER BY server_id NULLS FIRST, name""",
                (application_id, server_id),
            )
        else:
            rows = self._db.fetch_all(
                """SELECT id, application_id, name, description, command_type,
                          server_id, options, default_member_permissions,
                          dm_permission, nsfw, version, created_at, updated_at
                   FROM app_commands
                   WHERE application_id = ? AND server_id = ?
                   ORDER BY name""",
                (application_id, server_id),
            )

        return [self._row_to_command(row) for row in rows]

    def update_command(
        self,
        command_id: int,
        name: Optional[str] = None,
        description: Optional[str] = None,
        options: Optional[List[Dict[str, Any]]] = None,
        default_member_permissions: Optional[str] = None,
        dm_permission: Optional[bool] = None,
        nsfw: Optional[bool] = None,
    ) -> Command:
        """
        Update a command.

        Args:
            command_id: Command ID
            name: New name
            description: New description
            options: New options
            default_member_permissions: New permissions
            dm_permission: New DM permission
            nsfw: New NSFW flag

        Returns:
            Updated Command

        Raises:
            CommandNotFoundError: Command not found
            CommandValidationError: Invalid update data
        """
        command = self.get_command(command_id)
        if not command:
            raise CommandNotFoundError("Command not found")

        update_data = {}
        if name is not None:
            update_data["name"] = name
        if description is not None:
            update_data["description"] = description
        if options is not None:
            update_data["options"] = options
        if default_member_permissions is not None:
            update_data["default_member_permissions"] = default_member_permissions

        if update_data:
            update_data["command_type"] = command.command_type
            valid, issues = validate_command_update(update_data)
            if not valid:
                raise CommandValidationError("Command validation failed", issues)

        if name is not None and name.lower() != command.name:
            # Check for duplicate name (case-insensitive for CHAT_INPUT,
            # case-sensitive for USER/MESSAGE)
            lookup_name = (
                name.lower() if command.command_type == CommandType.CHAT_INPUT else name
            )
            if command.server_id is not None:
                existing = self._db.fetch_one(
                    """SELECT id FROM app_commands
                       WHERE application_id = ? AND name = ? AND server_id = ? AND id != ?""",
                    (
                        command.application_id,
                        lookup_name,
                        command.server_id,
                        command_id,
                    ),
                )
            else:
                existing = self._db.fetch_one(
                    """SELECT id FROM app_commands
                       WHERE application_id = ? AND name = ? AND server_id IS NULL AND id != ?""",
                    (command.application_id, lookup_name, command_id),
                )
            if existing:
                raise CommandValidationError(
                    "Command with this name already exists", ["Duplicate command name"]
                )

        updates = []
        params = []

        if name is not None:
            updates.append("name = ?")
            params.append(
                name.lower() if command.command_type == CommandType.CHAT_INPUT else name
            )

        if description is not None:
            updates.append("description = ?")
            params.append(description)

        if options is not None:
            updates.append("options = ?")
            params.append(json.dumps(options))

        if default_member_permissions is not None:
            updates.append("default_member_permissions = ?")
            params.append(default_member_permissions)

        if dm_permission is not None:
            updates.append("dm_permission = ?")
            params.append(1 if dm_permission else 0)

        if nsfw is not None:
            updates.append("nsfw = ?")
            params.append(1 if nsfw else 0)

        if updates:
            updates.append("version = version + 1")
            updates.append("updated_at = ?")
            params.append(self._current_time())
            params.append(command_id)

            try:
                self._db.execute(
                    f"UPDATE app_commands SET {', '.join(updates)} WHERE id = ?",
                    tuple(params),
                )
            except Exception as exc:
                # The duplicate-name SELECT above is advisory: two concurrent
                # renames (or a rename racing a create) can both see the name as
                # free, and the loser's UPDATE violates the authoritative
                # UNIQUE(application_id, name, server_id) constraint. Roll back
                # and translate to the same CommandValidationError the create
                # path surfaces so a lost race stays a clean domain error instead
                # of leaking a raw IntegrityError (HTTP 500). Any other DB error
                # propagates unchanged.
                self._db.rollback()
                msg = str(exc).lower()
                if "unique" in msg or "duplicate" in msg:
                    raise CommandValidationError(
                        "Command with this name already exists",
                        ["Duplicate command name"],
                    ) from exc
                raise

            logger.debug(f"Command updated: {command_id}")

        result = self.get_command(command_id)
        if result is None:
            raise CommandNotFoundError(f"Command {command_id} not found after update")
        return result

    def delete_command(self, command_id: int) -> bool:
        """
        Delete a command.

        Args:
            command_id: Command ID

        Returns:
            True if deleted

        Raises:
            CommandNotFoundError: Command not found
        """
        command = self.get_command(command_id)
        if not command:
            raise CommandNotFoundError("Command not found")

        self._db.execute("DELETE FROM app_commands WHERE id = ?", (command_id,))

        logger.info(f"Command deleted: {command.name} ({command_id})")
        return True

    def bulk_overwrite_commands(
        self,
        application_id: int,
        commands: List[Dict[str, Any]],
        server_id: Optional[int] = None,
    ) -> List[Command]:
        """
        Bulk overwrite commands for an application.

        SECURITY: all commands are validated before ANY mutation occurs.
        If any command fails validation, no commands are deleted or
        inserted, preventing a partial-data state on mid-loop failure.

        Args:
            application_id: Application ID
            commands: List of command data
            server_id: Server ID for guild commands

        Returns:
            List of registered Commands
        """
        # Phase 1: validate every command up front.
        for cmd_data in commands:
            valid, issues = validate_command(cmd_data)
            if not valid:
                raise CommandValidationError(
                    f"Command '{cmd_data.get('name', 'unknown')}' validation failed",
                    issues,
                )

        # Phase 2: delete existing + insert new in a single transaction.
        # Use begin_transaction / commit / rollback for atomicity.
        try:
            self._db.begin_transaction()

            if server_id:
                self._db.execute(
                    "DELETE FROM app_commands WHERE application_id = ? AND server_id = ?",
                    (application_id, server_id),
                )
            else:
                self._db.execute(
                    "DELETE FROM app_commands WHERE application_id = ? AND server_id IS NULL",
                    (application_id,),
                )

            result = []
            for cmd_data in commands:
                command = self.register_command(
                    application_id=application_id,
                    name=cmd_data["name"],
                    description=cmd_data.get("description", ""),
                    command_type=cmd_data.get("command_type", CommandType.CHAT_INPUT),
                    server_id=server_id,
                    options=cmd_data.get("options"),
                    default_member_permissions=cmd_data.get(
                        "default_member_permissions"
                    ),
                    dm_permission=cmd_data.get("dm_permission", True),
                    nsfw=cmd_data.get("nsfw", False),
                )
                result.append(command)

            self._db.commit()
        except Exception:
            try:
                self._db.rollback()
            except Exception as rollback_error:
                # The statement error below is the one the caller needs.
                logger.debug(f"command registry rollback failed: {rollback_error}")
            raise

        logger.info(f"Bulk overwrote {len(result)} commands for app {application_id}")
        return result

    def _row_to_command(self, row) -> Command:
        """Convert database row to Command."""
        options_data = json.loads(row["options"]) if row["options"] else []
        options = options_from_dict(options_data)

        return Command(
            id=row["id"],
            application_id=row["application_id"],
            name=row["name"],
            description=row["description"],
            command_type=CommandType(row["command_type"]),
            server_id=row["server_id"],
            options=options,
            default_member_permissions=row["default_member_permissions"],
            dm_permission=bool(row["dm_permission"]),
            nsfw=bool(row["nsfw"]),
            version=row["version"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
