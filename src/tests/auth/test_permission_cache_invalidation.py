"""Permission changes must refresh every cached view of the user.

The token verification cache holds a ``TokenInfo`` (permission map + account
state flags) for up to ten seconds, and the username lookup cache holds a full
``User`` for even longer.  A grant/revoke that only clears the former leaves a
stale permission map readable through the latter, so a still-valid token keeps
carrying privileges that were already taken away.
"""

from unittest.mock import patch


def _register_and_login(auth_manager, username):
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, result


class TestUsernamePermissionCache:
    def test_permission_grant_refreshes_username_cache(self, db, auth_manager):
        user, _ = _register_and_login(auth_manager, "perm_cache_grant_user")

        # Warm the username cache as an ordinary lookup would.
        cached = auth_manager.get_user_by_username("perm_cache_grant_user")
        assert "admin.system" not in cached.permissions

        auth_manager.grant_permission(user.id, "admin.system")

        fresh = auth_manager.get_user_by_username("perm_cache_grant_user")
        assert "admin.system" in fresh.permissions

    def test_permission_revoke_refreshes_username_cache(self, db, auth_manager):
        user, _ = _register_and_login(auth_manager, "perm_cache_revoke_user")
        auth_manager.grant_permission(user.id, "admin.system")
        assert (
            "admin.system"
            in auth_manager.get_user_by_username("perm_cache_revoke_user").permissions
        )

        # update_user replaces the whole permission map, so omitting the
        # previously granted scope revokes it.
        remaining = {
            key: value
            for key, value in user.permissions.items()
            if key != "admin.system"
        }
        auth_manager.update_user(user.id, permissions=remaining)

        fresh = auth_manager.get_user_by_username("perm_cache_revoke_user")
        assert "admin.system" not in fresh.permissions


class TestVerifyPermissionCache:
    def test_permission_grant_refreshes_verify_cache(self, db, auth_manager):
        user, result = _register_and_login(auth_manager, "perm_verify_grant_user")

        # Warm the token verification cache (carries the permission map).
        assert "admin.system" not in auth_manager.verify_token(result.token).permissions

        auth_manager.grant_permission(user.id, "admin.system")

        assert "admin.system" in auth_manager.verify_token(result.token).permissions


class TestPrivilegeCacheDropCounts:
    def test_helper_drops_each_namespace_exactly_once(self):
        """One call clears each cached auth view once -- no twin SCAN+DEL."""
        from collections import Counter
        from unittest.mock import patch

        import src.core.admin.permission_grant_cache as grant_cache
        import src.core.database as db_mod
        from src.core.auth.privilege_cache import invalidate_privilege_caches

        counts = Counter()
        grant_drops = []

        def counting_invalidate(pattern):
            counts[pattern] += 1
            return 0

        with (
            # The helper imports invalidate_pattern lazily from this module.
            patch.object(db_mod, "invalidate_pattern", counting_invalidate),
            patch.object(
                grant_cache,
                "invalidate_grant_cache",
                lambda: grant_drops.append(True),
            ),
        ):
            invalidate_privilege_caches()

        assert dict(counts) == {
            "token_verify:*": 1,
            "user_data:*": 1,
            "user_by_username:*": 1,
            "user_profile:*": 1,
        }, f"each auth cache namespace must be dropped once, got {dict(counts)}"
        assert grant_drops == [True], "the grant cache must be cleared exactly once"

    def test_update_user_permissions_drops_each_cached_view_once(
        self, db, auth_manager
    ):
        """A permission-map write evicts every view once, not twice."""
        from collections import Counter
        from unittest.mock import patch

        import src.core.database as db_mod
        from src.core.auth.managers import profile as profile_mod

        user, _ = _register_and_login(auth_manager, "perm_count_update_user")
        counts = Counter()
        deleted = []

        with (
            patch.object(
                profile_mod,
                "invalidate_pattern",
                lambda pattern: counts.update([pattern]) or 0,
            ),
            patch.object(db_mod, "cache_delete", lambda key: deleted.append(key)),
        ):
            auth_manager.update_user(
                user.id, permissions={**user.permissions, "admin.system": True}
            )

        assert dict(counts) == {
            "token_verify:*": 1,
            "user_data:*": 1,
            "user_by_username:*": 1,
        }, f"a permission write must drop each view once, got {dict(counts)}"
        assert deleted == [f"user_profile:{user.id}"]
