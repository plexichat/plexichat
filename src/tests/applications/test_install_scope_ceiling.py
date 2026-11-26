"""Install-time scopes must stay inside the application's registered ceiling."""

import pytest

from src.core.applications.exceptions import InvalidScopeError


@pytest.mark.applications
class TestInstallScopeCeiling:
    def test_install_rejects_scopes_beyond_application_ceiling(
        self, app_manager, test_user, test_server
    ):
        server, _owner = test_server
        app = app_manager.create_application(
            owner_id=test_user.id,
            name="Capped App",
            allowed_scopes=["identify"],
        )

        # guilds.members.read is globally valid but this application never
        # registered it; an install must not record a broader grant.
        with pytest.raises(InvalidScopeError):
            app_manager.install_application(
                application_id=app.id,
                server_id=server.id,
                installer_id=test_user.id,
                scopes=["identify", "guilds.members.read"],
            )

        assert app_manager.get_installations(application_id=app.id) == []

    def test_install_accepts_scopes_within_application_ceiling(
        self, app_manager, test_user, test_server
    ):
        server, _owner = test_server
        app = app_manager.create_application(
            owner_id=test_user.id,
            name="Capped App Ok",
            allowed_scopes=["identify", "bot"],
        )

        installation = app_manager.install_application(
            application_id=app.id,
            server_id=server.id,
            installer_id=test_user.id,
            scopes=["identify", "bot"],
        )
        assert installation.scopes == ["identify", "bot"]
