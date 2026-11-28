"""
Template manager - Handles server templates for cloning server structure.
"""

import time
import json
import secrets
import string
from typing import Optional, List, Dict, Any

import utils.config as config
import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

from ..models import (
    ServerTemplate,
    TemplateData,
    Server,
    ChannelType,
    AuditLogAction,
)
from ..exceptions import (
    ServerNotFoundError,
    TemplateNotFoundError,
    TemplateError,
    PermissionDeniedError,
)

# Per-user template cap: the old create_template ran a separate
# ``SELECT COUNT(*)`` and then issued a bare ``INSERT``. Two concurrent
# creators could both read a below-cap count and both insert, pushing the
# user past ``max_templates_per_user`` (a TOCTOU quota bypass). The guarded
# INSERT re-counts inside the write, so only one caller can take the last
# slot; ``rowcount == 0`` is an authoritative "limit reached" signal. SQLite
# serialises the single statement; PostgreSQL needs the advisory xact lock
# in create_template because READ COMMITTED would let two statements both
# observe a stale count.
_ATOMIC_TEMPLATE_INSERT_SQL = """
INSERT INTO srv_templates
    (id, name, description, creator_id, source_server_id, code, created_at, updated_at)
    SELECT ?, ?, ?, ?, ?, ?, ?, ?
    WHERE (SELECT COUNT(*) FROM srv_templates WHERE creator_id = ?) < ?
"""

# ``template_code_length`` is operator config: a tiny value makes the
# 62**length keyspace exhaustible on a busy fleet. The old ``while True``
# collision loop then pinned the worker with one SELECT per attempt forever.
# Cap the random draws and, once they are spent, derive a code from a
# snowflake id (unique across workers) with a single final probe.
_MAX_CODE_ATTEMPTS = 16
_MAX_CODE_LENGTH = 64


def _is_template_creator(creator_id: Any, user_id: Optional[int]) -> bool:
    """Only a genuine ``int`` creator id from the authoritative row proves ownership.

    ``ServerTemplate.creator_id`` is copied verbatim by ``_row_to_template``
    from the ``srv_templates`` row, so a malformed-but-coercible value (a float
    id such as ``7.0``, or ``True``) compares equal to a *different* caller's
    genuine integer id. The private-template read gate and the creator-only
    update/delete paths used loose ``==``/``!=`` checks, letting a stranger
    read, rewrite or delete somebody else's private template. Fail closed when
    the row cannot attest to an integer creator. ``type()`` (not
    ``isinstance``) also rejects ``bool``, which is an ``int`` subclass.
    """
    if type(creator_id) is not int or user_id is None:
        return False
    return creator_id == int(user_id)


class TemplateManager:
    """Manages server templates."""

    def __init__(self, db, server_manager):
        """
        Initialize the template manager.

        Args:
            db: Database instance
            server_manager: ServerManager instance
        """
        self._db = db
        self._server_manager = server_manager
        self._config = self._load_config()

    def _load_config(self) -> Dict[str, Any]:
        """Load template configuration."""
        defaults = {
            "max_templates_per_user": 25,
            "template_code_length": 8,
            "max_channels_in_template": 100,
            "max_roles_in_template": 50,
        }
        template_config = config.get("servers.templates", {})
        return {**defaults, **template_config}

    def _get_timestamp(self) -> int:
        """Get current timestamp in milliseconds."""
        return int(time.time() * 1000)

    def _generate_id(self) -> int:
        """Generate a new Snowflake ID."""
        return generate_snowflake_id()

    def _generate_template_code(self) -> str:
        """Generate a unique template code with a bounded collision loop."""
        try:
            length = int(self._config.get("template_code_length", 8))
        except (TypeError, ValueError):
            length = 8
        length = max(1, min(length, _MAX_CODE_LENGTH))
        chars = string.ascii_letters + string.digits
        for _ in range(_MAX_CODE_ATTEMPTS):
            code = "".join(secrets.choice(chars) for _ in range(length))
            existing = self._db.fetch_one(
                "SELECT 1 FROM srv_templates WHERE code = ?", (code,)
            )
            if not existing:
                return code

        # Keyspace exhausted (tiny configured length or a very full table).
        # A snowflake id is unique across workers, so its hex form (a subset
        # of ``chars``) makes the extended code unique without another probe
        # loop. Fail closed if even that collides rather than spinning forever.
        code = "".join(secrets.choice(chars) for _ in range(length)) + format(
            generate_snowflake_id(), "x"
        )
        if self._db.fetch_one(
            "SELECT 1 FROM srv_templates WHERE code = ?", (code,)
        ):
            raise TemplateError("Unable to generate a unique template code")
        return code

    def create_template(
        self,
        user_id: int,
        server_id: int,
        name: str,
        description: Optional[str] = None,
    ) -> ServerTemplate:
        """Create a template from an existing server."""
        server = self._server_manager.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        self._server_manager.require_permission(user_id, server_id, "templates.manage")

        name = name.strip()
        if not name:
            raise TemplateError("Template name cannot be empty")
        if len(name) > 100:
            raise TemplateError("Template name cannot exceed 100 characters")

        user_templates = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM srv_templates WHERE creator_id = ?",
            (user_id,),
        )
        max_templates = self._config.get("max_templates_per_user", 25)
        if user_templates and user_templates["count"] >= max_templates:
            raise TemplateError(f"Maximum templates ({max_templates}) reached")

        now = self._get_timestamp()
        template_id = self._generate_id()
        code = self._generate_template_code()

        # The COUNT read above is only advisory fast-fail feedback: two
        # concurrent creators can both observe a free slot. The authoritative
        # check is the guarded INSERT below, which re-counts at write time.
        #
        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERTs
        # both see a stale count. Serialise per creator with an advisory xact
        # lock. Namespace 170 stays clear of the invite (1/2), emoji (100/101),
        # sticker (102), reaction (103), soundboard (120), pack (121/122),
        # webhook (130), event (140), role (141), application (150), command
        # (151) and chunked-session (160) quota locks; masking to 30 bits keeps
        # the second key in signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (170, int(user_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            cursor = self._db.execute(
                _ATOMIC_TEMPLATE_INSERT_SQL,
                (
                    template_id,
                    name,
                    description,
                    user_id,
                    server_id,
                    code,
                    now,
                    now,
                    user_id,
                    max_templates,
                ),
            )
            # rowcount 0 means the count guard found this creator already at
            # (or over) the cap at insert time -- a concurrent creator lost
            # the race. Roll back and surface the same quota error the
            # advisory check would have raised.
            if getattr(cursor, "rowcount", 0) == 0:
                raise TemplateError(f"Maximum templates ({max_templates}) reached")
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        self._snapshot_server(template_id, server_id, user_id)

        self._log_audit(
            server_id, user_id, AuditLogAction.TEMPLATE_CREATE, "template", template_id
        )
        logger.debug(f"Created template {template_id} from server {server_id}")

        result = self.get_template(code, user_id)
        assert result is not None  # Should exist since we just created it
        return result

    def _snapshot_server(self, template_id: int, server_id: int, user_id: int) -> None:
        """Snapshot server structure into template data."""
        channels_data = []
        categories_data = []
        roles_data = []

        cat_rows = self._db.fetch_all(
            "SELECT * FROM srv_categories WHERE server_id = ? ORDER BY position",
            (server_id,),
        )
        for row in cat_rows:
            categories_data.append(
                {
                    "name": row["name"],
                    "position": row["position"],
                }
            )

        max_channels = self._config.get("max_channels_in_template", 100)
        ch_rows = self._db.fetch_all(
            "SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0 ORDER BY position LIMIT ?",
            (server_id, max_channels),
        )
        for row in ch_rows:
            # Read topic from topic_encrypted column (unencrypted topic column dropped in migration 029)
            topic = None
            if row.get("topic_encrypted"):
                if self._server_manager._encrypt_descriptions:
                    from src.utils.encryption import decrypt_data

                    try:
                        topic = decrypt_data(row["topic_encrypted"])
                    except Exception:
                        logger.debug(f"Failed to decrypt topic for channel {row['id']}")
                else:
                    topic = row["topic_encrypted"]

            channels_data.append(
                {
                    "name": row["name"],
                    "channel_type": row["channel_type"],
                    "category_position": self._get_category_position(
                        row["category_id"], cat_rows
                    ),
                    "position": row["position"],
                    "topic": topic,
                    "nsfw": bool(row["nsfw"]),
                    "slowmode_seconds": row["slowmode_seconds"],
                }
            )

        max_roles = self._config.get("max_roles_in_template", 50)
        role_rows = self._db.fetch_all(
            "SELECT * FROM srv_roles WHERE server_id = ? AND deleted = 0 AND is_default = 0 ORDER BY position DESC LIMIT ?",
            (server_id, max_roles),
        )
        for row in role_rows:
            perms = row["permissions"]
            if isinstance(perms, str):
                perms = json.loads(perms) if perms else {}
            roles_data.append(
                {
                    "name": row["name"],
                    "permissions": perms,
                    "color": row["color"],
                    "hoist": bool(row["hoist"]),
                    "mentionable": bool(row["mentionable"]),
                    "position": row["position"],
                }
            )

        now = self._get_timestamp()
        data_id = self._generate_id()

        self._db.execute(
            """INSERT INTO srv_template_data (id, template_id, channels, categories, roles, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                data_id,
                template_id,
                json.dumps(channels_data),
                json.dumps(categories_data),
                json.dumps(roles_data),
                now,
            ),
        )

    def _get_category_position(
        self, category_id: Optional[int], cat_rows: List[Dict[str, Any]]
    ) -> Optional[int]:
        """Get category position by ID."""
        if not category_id:
            return None
        for row in cat_rows:
            if row["id"] == category_id:
                return row["position"]
        return None

    def get_template(
        self, code: str, user_id: Optional[int] = None
    ) -> Optional[ServerTemplate]:
        """Get a template by code."""
        logger.debug(f"Looking up template: {code}")
        row = self._db.fetch_one(
            "SELECT * FROM srv_templates WHERE code = ?",
            (code,),
        )
        if not row:
            return None

        # Fail CLOSED for private templates: the caller identity is what
        # authorizes access, so an omitted/unknown user (``None``) must not be
        # treated as a wildcard grant. Previously the truthiness check let
        # every caller that omitted ``user_id`` read any private template.
        if not row["is_public"] and not _is_template_creator(
            row["creator_id"], user_id
        ):
            logger.debug(
                f"Template access denied: creator {row['creator_id']} != user {user_id}"
            )
            return None

        return self._row_to_template(row)

    def get_template_by_id(
        self, template_id: int, user_id: int
    ) -> Optional[ServerTemplate]:
        """Get a template by ID."""
        row = self._db.fetch_one(
            "SELECT * FROM srv_templates WHERE id = ?",
            (template_id,),
        )
        if not row:
            return None

        if not row["is_public"] and not _is_template_creator(
            row["creator_id"], user_id
        ):
            return None

        return self._row_to_template(row)

    def get_user_templates(self, user_id: int, limit: int = 50) -> List[ServerTemplate]:
        """Get templates created by a user."""
        rows = self._db.fetch_all(
            "SELECT * FROM srv_templates WHERE creator_id = ? ORDER BY created_at DESC LIMIT ?",
            # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*,
            # so a negative limit would bypass the page cap and dump the
            # whole table.
            (user_id, max(0, min(limit, 100))),
        )
        return [self._row_to_template(row) for row in rows]

    def get_public_templates(self, limit: int = 50) -> List[ServerTemplate]:
        """Get public templates."""
        rows = self._db.fetch_all(
            "SELECT * FROM srv_templates WHERE is_public = 1 ORDER BY usage_count DESC LIMIT ?",
            # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*,
            # so a negative limit would bypass the page cap and dump the
            # whole table.
            (max(0, min(limit, 100)),),
        )
        return [self._row_to_template(row) for row in rows]

    def preview_template(
        self, code: str, user_id: Optional[int] = None
    ) -> Optional[TemplateData]:
        """Preview template data without applying.

        Private templates are only previewable by their creator. The caller
        identity must be propagated to ``get_template``; passing ``None`` used
        to skip the privacy check entirely and leak a private template's
        channel/role snapshot to anyone holding its code.
        """
        template = self.get_template(code, user_id)
        if not template:
            raise TemplateNotFoundError("Template not found")

        row = self._db.fetch_one(
            "SELECT * FROM srv_template_data WHERE template_id = ?",
            (template.id,),
        )
        if not row:
            return None

        return self._row_to_template_data(row)

    def apply_template(
        self,
        user_id: int,
        code: str,
        server_name: str,
        server_description: Optional[str] = None,
    ) -> Optional[Server]:
        """Apply a template to create a new server."""
        template = self.get_template(code, user_id)
        if not template:
            raise TemplateNotFoundError("Template not found")

        data_row = self._db.fetch_one(
            "SELECT * FROM srv_template_data WHERE template_id = ?",
            (template.id,),
        )
        if not data_row:
            raise TemplateError("Template data not found")

        # Applying a template emits one srv_audit_log row per created channel
        # and role (plus the server-create row).  A full-sized template can hit
        # the configured 100-channel / 50-role ceiling, so writing each of those
        # rows with its own INSERT+autocommit dominated this synchronous request.
        # Buffer them for the whole operation: the bounded buffer flushes on
        # context exit (also on error), so every accepted audit row still lands.
        with self._server_manager._buffered_audit():
            server = self._server_manager.create_server(
                owner_id=user_id,
                name=server_name,
                description=server_description,
            )

            categories = (
                json.loads(data_row["categories"]) if data_row["categories"] else []
            )
            channels = json.loads(data_row["channels"]) if data_row["channels"] else []
            roles = json.loads(data_row["roles"]) if data_row["roles"] else []

            category_map: Dict[int, int] = {}
            for cat_data in sorted(categories, key=lambda x: x.get("position", 0)):
                cat = self._server_manager.create_category(
                    user_id=user_id,
                    server_id=server.id,
                    name=cat_data["name"],
                )
                category_map[cat_data["position"]] = cat.id

            for ch_data in sorted(channels, key=lambda x: x.get("position", 0)):
                cat_pos = ch_data.get("category_position")
                category_id = category_map.get(cat_pos) if cat_pos is not None else None

                self._server_manager.create_channel(
                    user_id=user_id,
                    server_id=server.id,
                    name=ch_data["name"],
                    channel_type=ChannelType(ch_data.get("channel_type", "text")),
                    category_id=category_id,
                    topic=ch_data.get("topic"),
                    nsfw=ch_data.get("nsfw", False),
                    slowmode_seconds=ch_data.get("slowmode_seconds", 0),
                )

            for role_data in sorted(
                roles, key=lambda x: x.get("position", 0), reverse=True
            ):
                self._server_manager.create_role(
                    user_id=user_id,
                    server_id=server.id,
                    name=role_data["name"],
                    permissions=role_data.get("permissions"),
                    color=role_data.get("color"),
                    hoist=role_data.get("hoist", False),
                    mentionable=role_data.get("mentionable", False),
                )

        self._db.execute(
            "UPDATE srv_templates SET usage_count = usage_count + 1 WHERE id = ?",
            (template.id,),
        )

        logger.debug(f"Applied template {template.id} to create server {server.id}")
        return self._server_manager.get_server(server.id, user_id)

    def delete_template(self, user_id: int, code: str) -> bool:
        """Delete a template."""
        row = self._db.fetch_one(
            "SELECT * FROM srv_templates WHERE code = ?",
            (code,),
        )
        if not row:
            raise TemplateNotFoundError("Template not found")
        template = self._row_to_template(row)

        if not _is_template_creator(template.creator_id, user_id):
            raise PermissionDeniedError(
                "Only the creator can delete this template", "templates.manage"
            )

        # Creator can be reassigned between the check above and these writes;
        # bind both deletes to the authoritative creator predicate so a former
        # creator cannot delete a template that now belongs to someone else.
        # Guard the child delete too so a lost race leaves the snapshot intact.
        self._db.execute(
            "DELETE FROM srv_template_data WHERE template_id = ? "
            "AND EXISTS (SELECT 1 FROM srv_templates "
            "WHERE id = ? AND creator_id = ?)",
            (template.id, template.id, int(user_id)),
        )
        cursor = self._db.execute(
            "DELETE FROM srv_templates WHERE id = ? AND creator_id = ?",
            (template.id, int(user_id)),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise PermissionDeniedError(
                "Template creator changed concurrently; refusing to delete",
                "templates.manage",
            )

        if template.source_server_id:
            self._log_audit(
                template.source_server_id,
                user_id,
                AuditLogAction.TEMPLATE_DELETE,
                "template",
                template.id,
            )

        return True

    def update_template(
        self,
        user_id: int,
        code: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        is_public: Optional[bool] = None,
    ) -> ServerTemplate:
        """Update template metadata."""
        row = self._db.fetch_one(
            "SELECT * FROM srv_templates WHERE code = ?",
            (code,),
        )
        if not row:
            raise TemplateNotFoundError("Template not found")
        template = self._row_to_template(row)

        if not _is_template_creator(template.creator_id, user_id):
            raise PermissionDeniedError(
                "Only the creator can update this template", "templates.manage"
            )

        updates = []
        params = []

        if name is not None:
            name = name.strip()
            if not name:
                raise TemplateError("Template name cannot be empty")
            updates.append("name = ?")
            params.append(name)

        if description is not None:
            updates.append("description = ?")
            params.append(description)

        if is_public is not None:
            updates.append("is_public = ?")
            params.append(1 if is_public else 0)

        if updates:
            # Only these columns are ever appended to ``updates`` above, so
            # the allow-list stays in sync with the builder by construction.
            allowed_columns = {
                "name",
                "description",
                "is_public",
            }
            # Single atomic UPDATE: one statement assigns every changed
            # column plus updated_at, so a mid-update failure cannot leave a
            # half-written row and the write costs one round trip instead of
            # one per column. Column names come only from the allow-list
            # (values stay parameterized) and the SET clause is joined, so
            # the static SQL-guard audit keeps passing.
            set_columns = []
            set_params = []
            for update, value in zip(updates, params):
                col_name = update.split(" = ")[0]
                if col_name not in allowed_columns:
                    raise ValueError(f"Invalid column name: {col_name}")
                set_columns.append(col_name)
                set_params.append(value)
            now = self._get_timestamp()
            set_columns.append("updated_at")
            set_params.append(now)
            set_clause = ", ".join(f"{col} = ?" for col in set_columns)
            # Re-check the authoritative creator predicate in the write so a
            # concurrent reassignment cannot let the former creator edit the
            # template; fail closed when the guarded update matches no row.
            query = (
                "UPDATE srv_templates SET "
                + set_clause
                + " WHERE id = ? AND creator_id = ?"
            )
            cursor = self._db.execute(query, (*set_params, template.id, int(user_id)))
            if getattr(cursor, "rowcount", 0) == 0:
                raise PermissionDeniedError(
                    "Template creator changed concurrently; refusing to update",
                    "templates.manage",
                )

        result = self.get_template(code, user_id)
        assert result is not None  # Should exist since we just updated it
        return result

    def _log_audit(
        self,
        server_id: int,
        user_id: int,
        action: AuditLogAction,
        target_type: Optional[str] = None,
        target_id: Optional[int] = None,
    ) -> None:
        """Log an audit entry."""
        entry_id = self._generate_id()
        now = self._get_timestamp()

        self._db.execute(
            """INSERT INTO srv_audit_log 
               (id, server_id, user_id, action, target_type, target_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (entry_id, server_id, user_id, action.value, target_type, target_id, now),
        )

    def _row_to_template(self, row: Dict[str, Any]) -> ServerTemplate:
        """Convert database row to ServerTemplate model."""
        return ServerTemplate(
            id=row["id"],
            name=row["name"],
            description=row["description"],
            creator_id=row["creator_id"],
            source_server_id=row["source_server_id"],
            code=row["code"],
            usage_count=row["usage_count"],
            is_public=bool(row["is_public"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _row_to_template_data(self, row: Dict[str, Any]) -> TemplateData:
        """Convert database row to TemplateData model."""
        channels = row["channels"]
        categories = row["categories"]
        roles = row["roles"]

        if isinstance(channels, str):
            channels = json.loads(channels) if channels else []
        if isinstance(categories, str):
            categories = json.loads(categories) if categories else []
        if isinstance(roles, str):
            roles = json.loads(roles) if roles else []

        return TemplateData(
            id=row["id"],
            template_id=row["template_id"],
            channels=channels or [],
            categories=categories or [],
            roles=roles or [],
            created_at=row["created_at"],
        )
