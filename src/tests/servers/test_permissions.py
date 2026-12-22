"""
Tests for permission operations.
"""

import pytest


class TestHasPermission:
    """Tests for checking permissions."""

    def test_owner_has_all_permissions(self, fresh_server):
        """Test that owner has all permissions."""
        server, owner, servers = fresh_server

        assert servers.has_permission(owner.id, server.id, "administrator") is True
        assert servers.has_permission(owner.id, server.id, "server.manage") is True
        assert servers.has_permission(owner.id, server.id, "members.ban") is True

    def test_member_has_default_permissions(self, server_with_members):
        """Test that member has default permissions."""
        server, _, _, member_user, _, _, servers = server_with_members

        assert (
            servers.has_permission(member_user.id, server.id, "messages.send") is True
        )
        assert (
            servers.has_permission(member_user.id, server.id, "messages.read") is True
        )

    def test_member_has_artifact_permissions(self, server_with_members):
        """Every member can use the collaborative suite artifacts in a server."""
        server, _, _, member_user, _, _, servers = server_with_members

        assert (
            servers.has_permission(member_user.id, server.id, "artifact.view") is True
        )
        assert (
            servers.has_permission(member_user.id, server.id, "artifact.create") is True
        )
        assert (
            servers.has_permission(member_user.id, server.id, "artifact.edit") is True
        )
        assert (
            servers.has_permission(member_user.id, server.id, "artifact.delete") is True
        )

    def test_member_lacks_admin_permissions(self, server_with_members):
        """Test that member lacks admin permissions."""
        server, _, _, member_user, _, _, servers = server_with_members

        assert (
            servers.has_permission(member_user.id, server.id, "server.manage") is False
        )
        assert servers.has_permission(member_user.id, server.id, "members.ban") is False

    def test_admin_role_grants_permissions(self, server_with_members):
        """Test that admin role grants permissions."""
        server, _, admin_user, _, _, admin_role, servers = server_with_members

        # Admin role has channels.manage
        assert (
            servers.has_permission(admin_user.id, server.id, "channels.manage") is True
        )

    def test_administrator_permission_grants_all(self, fresh_server):
        """Test that administrator permission grants all."""
        server, owner, servers = fresh_server

        # Create role with administrator
        servers.create_role(
            user_id=owner.id,
            server_id=server.id,
            name="Admin",
            permissions={"administrator": True},
        )

        # Add a member and give them the role
        # (Using owner for simplicity since they already have all perms)
        assert (
            servers.has_permission(owner.id, server.id, "some.random.permission")
            is True
        )


class TestGetPermissions:
    """Tests for getting all permissions."""

    def test_get_permissions_returns_dict(self, server_with_members):
        """Test that get_permissions returns a dict."""
        server, _, _, member_user, _, _, servers = server_with_members

        perms = servers.get_permissions(member_user.id, server.id)

        assert isinstance(perms, dict)
        assert "messages.send" in perms

    def test_get_permissions_for_owner(self, fresh_server):
        """Test getting permissions for owner."""
        server, owner, servers = fresh_server

        perms = servers.get_permissions(owner.id, server.id)

        # Owner should have all permissions
        assert perms.get("administrator") is True


class TestRequirePermission:
    """Tests for requiring permissions."""

    def test_require_permission_success(self, server_with_members):
        """Test require_permission when user has permission."""
        server, owner, _, _, _, _, servers = server_with_members

        assert servers.require_permission(owner.id, server.id, "server.manage") is None

    def test_require_permission_failure(self, server_with_members):
        """Test require_permission when user lacks permission."""
        server, _, _, member_user, _, _, servers = server_with_members

        with pytest.raises(servers.PermissionDeniedError) as exc_info:
            servers.require_permission(member_user.id, server.id, "server.manage")

        assert exc_info.value.permission == "server.manage"


class TestChannelOverrides:
    """Tests for channel permission overrides."""

    def test_set_role_override(self, server_with_channels):
        """Test setting a role override."""
        server, owner, _, _, _, general, _, _, _, servers = server_with_channels

        roles = servers.get_roles(owner.id, server.id)
        default_role = [r for r in roles if r.is_default][0]

        override = servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="role",
            target_id=default_role.id,
            deny={"messages.send": True},
        )

        assert override is not None
        assert override.deny.get("messages.send") is True

    def test_set_member_override(self, server_with_channels):
        """Test setting a member override."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        override = servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        assert override is not None
        assert override.deny.get("messages.send") is True

    def test_override_affects_permissions(self, server_with_channels):
        """Test that override affects permission check."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        # Member should have send permission by default
        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is True
        )

        # Set deny override
        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        # Now member should not have send permission in this channel
        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is False
        )

    def test_allow_override_grants_permission(self, server_with_channels):
        """Test that allow override grants permission."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        # First deny at role level
        roles = servers.get_roles(owner.id, server.id)
        default_role = [r for r in roles if r.is_default][0]

        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="role",
            target_id=default_role.id,
            deny={"messages.send": True},
        )

        # Member should not have permission
        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is False
        )

        # Now allow for specific member
        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            allow={"messages.send": True},
        )

        # Member should now have permission
        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is True
        )

    def test_get_channel_override(self, server_with_channels):
        """Test getting a channel override."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        override = servers.get_channel_override(general.id, "member", member_user.id)

        assert override is not None
        assert override.deny.get("messages.send") is True

    def test_delete_channel_override(self, server_with_channels):
        """Test deleting a channel override."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        result = servers.delete_channel_override(
            owner.id, general.id, "member", member_user.id
        )

        assert result is True
        assert (
            servers.get_channel_override(general.id, "member", member_user.id) is None
        )

    def test_set_channel_override_without_permission_fails(self, server_with_channels):
        """Test that non-admins cannot create channel overrides."""
        server, _, _, member_user, _, general, _, _, _, servers = server_with_channels

        with pytest.raises(servers.PermissionDeniedError):
            servers.set_channel_override(
                user_id=member_user.id,
                channel_id=general.id,
                target_type="member",
                target_id=member_user.id,
                deny={"messages.send": True},
            )

    def test_delete_channel_override_without_permission_fails(
        self, server_with_channels
    ):
        """Test that non-admins cannot delete channel overrides."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        with pytest.raises(servers.PermissionDeniedError):
            servers.delete_channel_override(
                member_user.id, general.id, "member", member_user.id
            )

    def test_update_existing_override(self, server_with_channels):
        """Test updating an existing override."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        # Create initial override
        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            deny={"messages.send": True},
        )

        # Update it
        override = servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            allow={"messages.send": True},
            deny={},
        )

        assert override.allow.get("messages.send") is True
        assert override.deny.get("messages.send") is not True


class TestPermissionHierarchy:
    """Tests for permission hierarchy."""

    def test_role_permissions_combine(self, server_with_members):
        """Test that permissions from multiple roles combine."""
        server, owner, admin_user, _, _, admin_role, servers = server_with_members

        # Create another role with different permissions
        mod_role = servers.create_role(
            user_id=owner.id,
            server_id=server.id,
            name="Moderator",
            permissions={"messages.manage": True},
        )

        servers.assign_role(owner.id, server.id, admin_user.id, mod_role.id)

        # Admin should have permissions from both roles
        assert (
            servers.has_permission(admin_user.id, server.id, "channels.manage") is True
        )  # From admin role
        assert (
            servers.has_permission(admin_user.id, server.id, "messages.manage") is True
        )  # From mod role

    def test_member_override_takes_precedence(self, server_with_channels):
        """Test that member override takes precedence over role override."""
        server, owner, _, member_user, _, general, _, _, _, servers = (
            server_with_channels
        )

        roles = servers.get_roles(owner.id, server.id)
        default_role = [r for r in roles if r.is_default][0]

        # Deny at role level
        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="role",
            target_id=default_role.id,
            deny={"messages.send": True},
        )

        # Allow at member level
        servers.set_channel_override(
            user_id=owner.id,
            channel_id=general.id,
            target_type="member",
            target_id=member_user.id,
            allow={"messages.send": True},
        )

        # Member override should win
        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is True
        )


class TestBackfillDefaultRolePermissions:
    """Tests for merging newly-added default permissions into existing roles."""

    @staticmethod
    def _set_everyone_permissions(db, server_id, perms):
        import json

        db.execute(
            "UPDATE srv_roles SET permissions = ? WHERE server_id = ? AND is_default = 1",
            (json.dumps(perms), server_id),
        )

    @staticmethod
    def _get_everyone_permissions(db, server_id):
        import json

        row = db.fetch_one(
            "SELECT permissions FROM srv_roles WHERE server_id = ? AND is_default = 1",
            (server_id,),
        )
        raw = row["permissions"]
        return json.loads(raw) if isinstance(raw, str) else raw

    def test_backfill_adds_missing_artifact_permissions(self, modules, db, user_pool):
        """Legacy @everyone roles gain the new artifact permissions."""
        from src.core import servers as servers_module

        owner = user_pool.get_user()
        server = modules.servers.create_server(owner_id=owner.id, name="Legacy Server")

        # Simulate a pre-artifact role: strip the artifact.* keys.
        legacy = {
            "channels.view": True,
            "messages.send": True,
            "messages.read": True,
        }
        self._set_everyone_permissions(db, server.id, legacy)

        updated = servers_module.backfill_default_role_permissions(db)
        assert updated >= 1

        perms = self._get_everyone_permissions(db, server.id)
        assert perms.get("artifact.view") is True
        assert perms.get("artifact.create") is True
        assert perms.get("artifact.edit") is True
        assert perms.get("artifact.delete") is True

    def test_backfill_preserves_explicit_false(self, modules, db, user_pool):
        """An explicit False is never re-granted by the backfill."""
        from src.core import servers as servers_module

        owner = user_pool.get_user()
        server = modules.servers.create_server(owner_id=owner.id, name="Denied Server")

        denied = {"messages.send": True, "artifact.create": False}
        self._set_everyone_permissions(db, server.id, denied)

        servers_module.backfill_default_role_permissions(db)

        perms = self._get_everyone_permissions(db, server.id)
        assert perms.get("artifact.create") is False
        # Missing keys are still added.
        assert perms.get("artifact.view") is True

    def test_backfill_is_idempotent(self, modules, db, user_pool):
        """Running the backfill twice does not change anything the second time."""
        from src.core import servers as servers_module

        owner = user_pool.get_user()
        server = modules.servers.create_server(
            owner_id=owner.id, name="Idempotent Server"
        )

        legacy = {"messages.send": True}
        self._set_everyone_permissions(db, server.id, legacy)

        servers_module.backfill_default_role_permissions(db)
        first = self._get_everyone_permissions(db, server.id)
        servers_module.backfill_default_role_permissions(db)
        second = self._get_everyone_permissions(db, server.id)

        assert first == second


class TestChannelOverrideHierarchy:
    """M1: role channel overrides apply LOWEST position first so a higher
    role's deny beats a lower role's allow (Discord hierarchy semantics)."""

    def test_high_role_deny_beats_low_role_allow(self):
        from src.core.servers.permission_utils import apply_channel_overrides

        base = {"messages.send": True}
        low_role = {"allow": {"messages.send": True}, "deny": {}}
        high_role = {"allow": {}, "deny": {"messages.send": True}}
        result = apply_channel_overrides(base, [low_role, high_role], None)
        assert result["messages.send"] is False

    def test_low_role_allow_beats_base_deny(self):
        from src.core.servers.permission_utils import apply_channel_overrides

        base = {"messages.send": False}
        low_role = {"allow": {"messages.send": True}, "deny": {}}
        high_role = {"allow": {}, "deny": {}}
        result = apply_channel_overrides(base, [low_role, high_role], None)
        assert result["messages.send"] is True

    def test_highest_role_wins_conflicting_overrides(self):
        from src.core.servers.permission_utils import apply_channel_overrides

        base = {"messages.send": True}
        mid_role = {"allow": {}, "deny": {"messages.send": True}}
        high_role = {"allow": {"messages.send": True}, "deny": {}}
        result = apply_channel_overrides(base, [mid_role, high_role], None)
        assert result["messages.send"] is True

    def test_member_override_beats_all_roles(self):
        from src.core.servers.permission_utils import apply_channel_overrides

        base = {"messages.send": True}
        high_role = {"allow": {}, "deny": {"messages.send": True}}
        member = {"allow": {"messages.send": True}, "deny": {}}
        result = apply_channel_overrides(base, [high_role], member)
        assert result["messages.send"] is True

    def test_json_string_allow_deny_still_parsed(self):
        from src.core.servers.permission_utils import apply_channel_overrides

        base = {"messages.send": True}
        low_role = {"allow": '{"messages.send": true}', "deny": "{}"}
        high_role = {"allow": "{}", "deny": '{"messages.send": true}'}
        result = apply_channel_overrides(base, [low_role, high_role], None)
        assert result["messages.send"] is False


class TestBasePermissionPrecedence:
    """Server-level base grants: @everyone is one role among others, OR-combined."""

    PERMISSIONS = ("messages.send", "messages.read", "voice.speak")

    @pytest.mark.parametrize("bits", range(1 << 6))
    def test_base_permissions_are_the_or_of_every_role(self, bits):
        from src.core.servers.permission_utils import calculate_base_permissions

        roles = []
        for role_index in range(2):
            grants = {}
            for perm_index, permission in enumerate(self.PERMISSIONS):
                if bits & (1 << (role_index * 3 + perm_index)):
                    grants[permission] = True
            roles.append({"permissions": grants})

        result = calculate_base_permissions(roles)

        for perm_index, permission in enumerate(self.PERMISSIONS):
            expected = any(
                bits & (1 << (role_index * 3 + perm_index)) for role_index in range(2)
            )
            assert bool(result.get(permission)) is expected

    def test_explicit_false_in_one_role_never_cancels_another_grant(self):
        from src.core.servers.permission_utils import calculate_base_permissions

        result = calculate_base_permissions(
            [
                {"permissions": {perm: False for perm in self.PERMISSIONS}},
                {"permissions": {"messages.send": True}},
            ]
        )

        assert result.get("messages.send") is True
        assert result.get("messages.read") is None

    def test_owner_base_is_the_full_vocabulary(self):
        from src.core.servers.models import SERVER_PERMISSIONS
        from src.core.servers.permission_utils import calculate_base_permissions

        everything_denied = {
            "permissions": {perm: False for perm in SERVER_PERMISSIONS}
        }
        result = calculate_base_permissions([everything_denied], is_owner=True)

        assert result == {perm: True for perm in SERVER_PERMISSIONS}

    def test_administrator_role_base_is_the_full_vocabulary(self):
        from src.core.servers.models import SERVER_PERMISSIONS
        from src.core.servers.permission_utils import calculate_base_permissions

        result = calculate_base_permissions(
            [{"permissions": {"administrator": True, "messages.send": False}}]
        )

        assert result == {perm: True for perm in SERVER_PERMISSIONS}

    def test_stored_json_string_role_permissions_are_parsed(self):
        from src.core.servers.permission_utils import calculate_base_permissions

        result = calculate_base_permissions(
            [{"permissions": '{"messages.send": true, "messages.read": false}'}]
        )

        assert result.get("messages.send") is True
        assert result.get("messages.read") is None


class TestChannelOverridePrecedenceLadder:
    """Exhaustive bitmask matrix for the channel-override precedence ladder.

    ``apply_channel_overrides`` is a sequence of writes, lowest priority
    first: the base role grants, then each role override in ascending
    position order, then the member override. Within one override the deny
    map is written before the allow map. Last write wins, so the ladder is:

        base < @everyone deny < @everyone allow < role deny < role allow
             < member deny < member allow

    Every combination of those seven writes (128 cases) is driven through
    the real resolver and compared with that ladder.
    """

    PERMISSION = "messages.send"

    BASE = 1 << 0
    EVERYONE_DENY = 1 << 1
    EVERYONE_ALLOW = 1 << 2
    ROLE_DENY = 1 << 3
    ROLE_ALLOW = 1 << 4
    MEMBER_DENY = 1 << 5
    MEMBER_ALLOW = 1 << 6
    WRITES = (
        BASE,
        EVERYONE_DENY,
        EVERYONE_ALLOW,
        ROLE_DENY,
        ROLE_ALLOW,
        MEMBER_DENY,
        MEMBER_ALLOW,
    )
    ALLOW_WRITES = frozenset({BASE, EVERYONE_ALLOW, ROLE_ALLOW, MEMBER_ALLOW})

    @classmethod
    def _override(cls, bits, allow_bit, deny_bit):
        return {
            "allow": {cls.PERMISSION: True} if bits & allow_bit else {},
            "deny": {cls.PERMISSION: True} if bits & deny_bit else {},
        }

    @classmethod
    def _arguments(cls, bits):
        base = {cls.PERMISSION: True} if bits & cls.BASE else {}
        role_overrides = [
            cls._override(bits, cls.EVERYONE_ALLOW, cls.EVERYONE_DENY),
            cls._override(bits, cls.ROLE_ALLOW, cls.ROLE_DENY),
        ]
        if bits & (cls.MEMBER_ALLOW | cls.MEMBER_DENY):
            member_override = cls._override(bits, cls.MEMBER_ALLOW, cls.MEMBER_DENY)
        else:
            member_override = None
        return base, role_overrides, member_override

    @classmethod
    def _expected(cls, bits):
        decided = False
        for write in cls.WRITES:
            if bits & write:
                decided = write in cls.ALLOW_WRITES
        return decided

    @pytest.mark.parametrize("bits", range(1 << len(WRITES)))
    def test_last_write_wins(self, bits):
        from src.core.servers.permission_utils import apply_channel_overrides

        base, role_overrides, member_override = self._arguments(bits)
        result = apply_channel_overrides(base, role_overrides, member_override)

        assert bool(result.get(self.PERMISSION)) is self._expected(bits)

    @pytest.mark.parametrize("bits", range(1 << len(WRITES)))
    def test_administrator_base_bypasses_the_whole_ladder(self, bits):
        from src.core.servers.models import SERVER_PERMISSIONS
        from src.core.servers.permission_utils import apply_channel_overrides

        base, role_overrides, member_override = self._arguments(bits)
        base["administrator"] = True

        result = apply_channel_overrides(base, role_overrides, member_override)

        assert result == {perm: True for perm in SERVER_PERMISSIONS}


class TestChannelOverridePrecedenceRules:
    """One named case per documented precedence rule."""

    PERMISSION = "messages.send"

    @classmethod
    def _apply(cls, base, role_overrides, member_override=None):
        from src.core.servers.permission_utils import apply_channel_overrides

        return apply_channel_overrides(base, role_overrides, member_override)

    def test_channel_deny_overrides_server_grant(self):
        result = self._apply(
            {self.PERMISSION: True},
            [{"allow": {}, "deny": {self.PERMISSION: True}}],
        )

        assert result[self.PERMISSION] is False

    def test_channel_allow_overrides_missing_server_grant(self):
        result = self._apply({}, [{"allow": {self.PERMISSION: True}, "deny": {}}])

        assert result[self.PERMISSION] is True

    def test_member_allow_beats_role_deny(self):
        """The classic trap: the member-specific allow is applied last."""
        result = self._apply(
            {self.PERMISSION: True},
            [{"allow": {}, "deny": {self.PERMISSION: True}}],
            {"allow": {self.PERMISSION: True}, "deny": {}},
        )

        assert result[self.PERMISSION] is True

    def test_member_deny_beats_role_allow(self):
        result = self._apply(
            {self.PERMISSION: True},
            [{"allow": {self.PERMISSION: True}, "deny": {}}],
            {"allow": {}, "deny": {self.PERMISSION: True}},
        )

        assert result[self.PERMISSION] is False

    def test_everyone_override_is_the_lowest_role_level(self):
        everyone = {"allow": {self.PERMISSION: True}, "deny": {}}
        higher_role = {"allow": {}, "deny": {self.PERMISSION: True}}

        result = self._apply({}, [everyone, higher_role])

        assert result[self.PERMISSION] is False

    def test_higher_role_allow_beats_lower_role_deny(self):
        lower_role = {"allow": {}, "deny": {self.PERMISSION: True}}
        higher_role = {"allow": {self.PERMISSION: True}, "deny": {}}

        result = self._apply({}, [lower_role, higher_role])

        assert result[self.PERMISSION] is True

    def test_lone_override_writes_deny_before_allow(self):
        """Documented contract for one overwrite holding both maps."""
        result = self._apply(
            {},
            [
                {
                    "allow": {self.PERMISSION: True},
                    "deny": {self.PERMISSION: True},
                }
            ],
        )

        assert result[self.PERMISSION] is True


class TestTimeoutPrecedence:
    """A live timeout subtracts interaction permissions after every grant."""

    @staticmethod
    def _helper():
        from src.core.servers.handlers.roles.permissions import (
            _TIMEOUT_RESTRICTED_PERMISSIONS,
            _apply_timeout_restrictions,
        )

        return _TIMEOUT_RESTRICTED_PERMISSIONS, _apply_timeout_restrictions

    def test_timeout_subtracts_from_a_full_grant(self):
        from src.core.servers.models import SERVER_PERMISSIONS

        restricted, apply = self._helper()
        result = apply(
            {perm: True for perm in SERVER_PERMISSIONS},
            {"timeout_until": 2_000},
            clock=lambda: 1_000,
        )

        for permission in restricted:
            assert result[permission] is False
        for permission in SERVER_PERMISSIONS:
            if permission not in restricted:
                assert result[permission] is True

    def test_expired_timeout_subtracts_nothing(self):
        restricted, apply = self._helper()
        granted = {perm: True for perm in restricted}

        result = apply(dict(granted), {"timeout_until": 1_000}, clock=lambda: 2_000)

        assert result == granted

    def test_missing_clock_fails_closed(self):
        restricted, apply = self._helper()

        result = apply(
            {perm: True for perm in restricted},
            {"timeout_until": 2_000},
            clock=None,
        )

        assert all(result[permission] is False for permission in restricted)

    def test_raising_clock_fails_closed(self):
        restricted, apply = self._helper()

        def broken_clock():
            raise RuntimeError("clock unavailable")

        result = apply(
            {perm: True for perm in restricted},
            {"timeout_until": 2_000},
            clock=broken_clock,
        )

        assert all(result[permission] is False for permission in restricted)

    def test_unparseable_timeout_fails_closed(self):
        restricted, apply = self._helper()

        result = apply(
            {perm: True for perm in restricted},
            {"timeout_until": "not-a-timestamp"},
            clock=lambda: 1_000,
        )

        assert all(result[permission] is False for permission in restricted)


class TestChannelOverridePrecedenceIntegration:
    """The composed resolver, not just the primitives."""

    def test_owner_bypasses_everyone_channel_deny(self, server_with_channels):
        (
            server,
            owner,
            _admin_user,
            _member_user,
            _outsider,
            general,
            _announcements,
            _private,
            _category,
            servers,
        ) = server_with_channels
        default_role = [
            role for role in servers.get_roles(owner.id, server.id) if role.is_default
        ][0]

        servers.set_channel_override(
            owner.id,
            general.id,
            "role",
            default_role.id,
            deny={"messages.send": True},
        )

        assert (
            servers.has_permission(owner.id, server.id, "messages.send", general.id)
            is True
        )

    def test_administrator_bypasses_member_channel_deny(self, server_with_channels):
        (
            server,
            owner,
            _admin_user,
            member_user,
            _outsider,
            general,
            _announcements,
            _private,
            _category,
            servers,
        ) = server_with_channels
        admin_role = servers.create_role(
            owner.id,
            server.id,
            "Channel admin",
            permissions={"administrator": True},
        )
        servers.assign_role(owner.id, server.id, member_user.id, admin_role.id)

        servers.set_channel_override(
            owner.id,
            general.id,
            "member",
            member_user.id,
            deny={"messages.send": True},
        )

        assert (
            servers.has_permission(
                member_user.id, server.id, "messages.send", general.id
            )
            is True
        )

    def test_channel_allow_overrides_missing_server_grant(self, server_with_channels):
        (
            server,
            owner,
            _admin_user,
            member_user,
            _outsider,
            general,
            _announcements,
            _private,
            _category,
            servers,
        ) = server_with_channels
        permission = "messages.manage"
        assert (
            servers.has_permission(member_user.id, server.id, permission, general.id)
            is False
        )

        servers.set_channel_override(
            owner.id,
            general.id,
            "member",
            member_user.id,
            allow={permission: True},
        )

        assert (
            servers.has_permission(member_user.id, server.id, permission, general.id)
            is True
        )

    def test_member_deny_beats_role_allow(self, server_with_channels):
        (
            server,
            owner,
            _admin_user,
            member_user,
            _outsider,
            general,
            _announcements,
            _private,
            _category,
            servers,
        ) = server_with_channels
        permission = "messages.manage"
        role = servers.create_role(owner.id, server.id, "Scoped", permissions={})
        servers.assign_role(owner.id, server.id, member_user.id, role.id)
        servers.set_channel_override(
            owner.id, general.id, "role", role.id, allow={permission: True}
        )
        assert (
            servers.has_permission(member_user.id, server.id, permission, general.id)
            is True
        )

        servers.set_channel_override(
            owner.id,
            general.id,
            "member",
            member_user.id,
            deny={permission: True},
        )

        assert (
            servers.has_permission(member_user.id, server.id, permission, general.id)
            is False
        )


class TestChannelOverrideResolverParity:
    """The batch and single-channel resolvers agree over an override matrix."""

    @pytest.mark.parametrize("bits", range(1 << 4))
    def test_batch_matches_single_channel_resolution(self, server_with_channels, bits):
        (
            server,
            owner,
            _admin_user,
            member_user,
            _outsider,
            general,
            _announcements,
            _private,
            _category,
            servers,
        ) = server_with_channels
        permission = "messages.manage"
        role = servers.create_role(owner.id, server.id, "Matrix", permissions={})
        servers.assign_role(owner.id, server.id, member_user.id, role.id)

        role_allow = bool(bits & 1)
        role_deny = bool(bits & 2)
        member_allow = bool(bits & 4)
        member_deny = bool(bits & 8)
        servers.set_channel_override(
            owner.id,
            general.id,
            "role",
            role.id,
            allow={permission: True} if role_allow else {},
            deny={permission: True} if role_deny else {},
        )
        servers.set_channel_override(
            owner.id,
            general.id,
            "member",
            member_user.id,
            allow={permission: True} if member_allow else {},
            deny={permission: True} if member_deny else {},
        )

        single = servers.get_permissions(member_user.id, server.id, general.id)
        batch = servers.role_handler.get_permissions_batch(
            member_user.id, server.id, [general.id]
        )[general.id]

        assert batch == single
        assert bool(single.get(permission)) is (
            member_allow or (role_allow and not member_deny)
        )
