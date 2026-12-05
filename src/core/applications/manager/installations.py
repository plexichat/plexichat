import json
from typing import Any, Optional, List

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.security.hardening import HardeningViolation

from ..models import ApplicationInstallation
from ..exceptions import (
    ApplicationNotFoundError,
    InstallationExistsError,
    InstallationNotFoundError,
    InvalidScopeError,
    PermissionDeniedError,
)
from ..oauth.scopes import (
    VALID_SCOPES,
    require_allowed_scopes,
    require_valid_scopes,
    scopes_are_subset,
)
from .row_mappers import row_to_installation
from .protocol import ApplicationManagerProtocol


def _is_genuine_installer(installer_id: Any, user_id: SnowflakeID) -> bool:
    """Only a genuine ``int`` installer id from the authoritative row proves authority.

    ``uninstall_application`` used a loose ``int(installer_id) == int(user_id)``
    comparison against the ``app_installations.installer_id`` column. That
    column is written verbatim from the caller's ``installer_id`` at install
    time, so a malformed-but-coercible value (a float id such as ``100.0``,
    ``True``, numeric text like ``"100"``, or a truncating ``5.9``) compares
    equal to a non-installer's integer id, letting a stranger remove an
    application from a server they neither installed onto nor manage.
    Require a genuine integer from the row and fail closed otherwise.
    ``type()`` (not ``isinstance``) also rejects ``bool``, an ``int`` subclass.
    """
    if type(installer_id) is not int:
        return False
    return installer_id == int(user_id)


def _scopes_within_app_ceiling(app, scopes: Optional[List[str]]) -> List[str]:
    """Only record install scopes that fit the application's registered ceiling.

    ``app_applications.allowed_scopes`` is the ceiling an application
    registered at creation/update time. Installer-supplied scopes used to be
    written to ``app_installations`` verbatim, so a caller could record a
    grant broader than anything the application was ever allowed to request --
    the same escalation the OAuth flow already blocks. Enforce that ceiling at
    this core boundary, before any row is written. A legacy/empty ceiling
    means the full default set, matching the OAuth flow's interpretation.
    """
    if not scopes:
        return []
    try:
        requested = require_valid_scopes(scopes)
        ceiling = require_allowed_scopes(app.allowed_scopes or sorted(VALID_SCOPES))
    except HardeningViolation as exc:
        raise InvalidScopeError(str(exc)) from exc
    if not scopes_are_subset(requested, ceiling):
        denied = sorted(set(requested) - set(ceiling))
        raise InvalidScopeError(
            "Application is not permitted to grant: " + ", ".join(denied)
        )
    return requested


class InstallationMixin(ApplicationManagerProtocol):
    def install_application(
        self,
        application_id: SnowflakeID,
        server_id: SnowflakeID,
        installer_id: SnowflakeID,
        permissions: str = "0",
        scopes: Optional[List[str]] = None,
    ) -> ApplicationInstallation:
        app = self.get_application(application_id)
        if not app:
            raise ApplicationNotFoundError("Application not found")

        # Object-level authorization at the core boundary. ``installer_id``
        # is the actor recorded on the installation row; a caller that
        # reaches this public API must hold ``server.manage`` on the target
        # server. Production wiring always supplies the servers module (the
        # approve_bot path already gates on the same permission), so a
        # non-manager can no longer install into a server they do not manage.
        if self._servers is not None and not self._servers.has_permission(
            installer_id, server_id, "server.manage"
        ):
            raise PermissionDeniedError(
                "Missing required permission to install this application",
                "server.manage",
            )

        scopes = _scopes_within_app_ceiling(app, scopes)

        existing = self._db.fetch_one(
            "SELECT id FROM app_installations WHERE application_id = ? AND server_id = ?",
            (application_id, server_id),
        )
        if existing:
            raise InstallationExistsError(
                "Application is already installed on this server"
            )

        installation_id = self._generate_id()
        now = self._get_timestamp()

        self._db.execute(
            """INSERT INTO app_installations
               (id, application_id, server_id, installer_id, permissions, scopes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                installation_id,
                application_id,
                server_id,
                installer_id,
                permissions,
                json.dumps(scopes or []),
                now,
                now,
            ),
        )

        if app.bot_id and self._servers:
            try:
                self._servers.add_member(server_id, app.bot_id)
            except Exception as e:
                logger.warning(f"Failed to add bot to server: {e}")

        logger.info(f"Application {application_id} installed on server {server_id}")

        return ApplicationInstallation(
            id=installation_id,
            application_id=application_id,
            server_id=server_id,
            installer_id=installer_id,
            permissions=permissions,
            scopes=scopes or [],
            created_at=now,
            updated_at=now,
        )

    def uninstall_application(
        self,
        application_id: SnowflakeID,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
    ) -> bool:
        installation = self._db.fetch_one(
            "SELECT id, installer_id FROM app_installations "
            "WHERE application_id = ? AND server_id = ?",
            (application_id, server_id),
        )
        if not installation:
            raise InstallationNotFoundError(
                "Application is not installed on this server"
            )

        # Object-level authorization at the core boundary. ``user_id`` used to
        # be accepted and then ignored, so any internal caller of this public
        # API could uninstall an application from a server it neither installed
        # onto nor manages. Only the original installer or a caller holding
        # server.manage may remove an installation. When no servers module is
        # wired the permission half cannot be evaluated, so a non-installer is
        # denied (fail closed) rather than being granted every server.
        if isinstance(installation, dict):
            installer_id = installation.get("installer_id")
        else:
            installer_id = installation[1] if len(installation) > 1 else None
        is_installer = installer_id is not None and _is_genuine_installer(
            installer_id, user_id
        )
        can_manage = bool(
            self._servers
            and self._servers.has_permission(user_id, server_id, "server.manage")
        )
        if not (is_installer or can_manage):
            raise PermissionDeniedError(
                "Missing required permission to uninstall this application",
                "server.manage",
            )

        self._db.execute(
            "DELETE FROM app_installations WHERE application_id = ? AND server_id = ?",
            (application_id, server_id),
        )

        app = self.get_application(application_id)
        if app and app.bot_id and self._servers:
            try:
                self._servers.remove_member(app.bot_id, server_id)
            except Exception as e:
                logger.warning(f"Failed to remove bot from server: {e}")

        logger.info(f"Application {application_id} uninstalled from server {server_id}")
        return True

    def get_installations(
        self,
        application_id: Optional[SnowflakeID] = None,
        server_id: Optional[SnowflakeID] = None,
    ) -> List[ApplicationInstallation]:
        if application_id and server_id:
            rows = self._db.fetch_all(
                """SELECT id, application_id, server_id, installer_id, permissions,
                          scopes, created_at, updated_at
                   FROM app_installations
                   WHERE application_id = ? AND server_id = ?""",
                (application_id, server_id),
            )
        elif application_id:
            rows = self._db.fetch_all(
                """SELECT id, application_id, server_id, installer_id, permissions,
                          scopes, created_at, updated_at
                   FROM app_installations WHERE application_id = ?""",
                (application_id,),
            )
        elif server_id:
            rows = self._db.fetch_all(
                """SELECT id, application_id, server_id, installer_id, permissions,
                          scopes, created_at, updated_at
                   FROM app_installations WHERE server_id = ?""",
                (server_id,),
            )
        else:
            rows = self._db.fetch_all(
                """SELECT id, application_id, server_id, installer_id, permissions,
                          scopes, created_at, updated_at
                   FROM app_installations"""
            )

        return [row_to_installation(row) for row in rows]
