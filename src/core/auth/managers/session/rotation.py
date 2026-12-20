"""Session-id rotation at privilege / credential transitions.

A session created *before* a security-bearing transition (2FA enable/disable,
email change, password change, ...) is an authentication credential an attacker
may already know: a bearer token stolen from a password-only session keeps
working after the victim adds a second factor unless the session identifier is
regenerated. Revoking other sessions is not enough -- the current one is
usually preserved so the legitimate user is not logged out, and that preserved
id is exactly the fixated/stale credential.

:meth:`RotationMixin.rotate_session_id` revokes the supplied session and mints
a brand-new one (new id **and** new secret), carrying over the device and the
blind-indexed IP/User-Agent binding so the user keeps a working, equally bound
session while the old id/token stops authenticating immediately.
"""

from typing import Optional

from ...exceptions import TokenExpiredError, TokenInvalidError
from ...models import Session
from ..protocol import AuthManagerProtocol

from ...session_lifetime import absolute_session_expired, dict_config_block
from ...tokens import is_expired


class RotationMixin(AuthManagerProtocol):
    def rotate_session_id(self, user_id: int, old_session_id: int) -> Session:
        """Invalidate ``old_session_id`` and return a freshly minted session.

        The new session gets a new snowflake id and a new random token secret;
        it inherits the old session's device id and (decrypted) IP/User-Agent so
        token binding and trusted-device expiry keep working. The old session is
        revoked through :meth:`revoke_session`, which also drops the verify
        cache and closes any gateway socket bound to it.

        Fails closed with :class:`TokenInvalidError` when the supplied id does
        not name a live session owned by ``user_id`` -- a caller cannot rotate
        (and thereby keep alive) somebody else's or already-dead session. An
        *expired* (but not yet revoked/reaped) row is likewise refused: rotation
        is a credential-minting write, so it must apply the same expiry gates as
        :meth:`refresh_session` and the live verifier instead of laundering a
        dead bearer into a brand-new session with a fresh creation clock.

        The owner's *live* account state gates the mint too, mirroring
        :meth:`refresh_session`: a failed-login lockout sets
        ``account_locked = 1`` and a deletion schedule sets a non-active
        ``deletion_status`` WITHOUT revoking ``auth_sessions``, so the
        session row alone cannot express a suspended/being-deleted owner.
        Without this gate rotation handed that dead account a fresh, valid
        credential with a reset creation clock.
        """
        # Resolve the owner in the SAME authoritative SELECT as the session
        # (no check->use TOCTOU), using a correlated subquery so the base
        # ``FROM auth_sessions`` shape is preserved for existing
        # drivers/doubles. COALESCE to 'missing' so a vanished owner row
        # fails closed. Test doubles that do not project the extra column
        # simply have no ``owner_state`` key and keep their historical
        # result -- exactly as refresh_session treats them.
        row = self._db.fetch_one(
            "SELECT *, "
            "COALESCE((SELECT CASE "
            "WHEN account_locked = 1 THEN 'locked' "
            "WHEN LOWER(COALESCE(deletion_status, 'active')) "
            "NOT IN ('active', 'none', '') THEN 'inactive' "
            "ELSE 'active' END FROM auth_users WHERE id = user_id), "
            "'missing') AS owner_state "
            "FROM auth_sessions WHERE id = ? AND user_id = ?",
            (old_session_id, user_id),
        )
        if not row or row.get("revoked"):
            raise TokenInvalidError("Session no longer valid")
        owner_state = row.get("owner_state")
        if owner_state is not None and str(owner_state).lower() != "active":
            raise TokenInvalidError("Session no longer valid")

        now = self._get_timestamp()
        # Mirror refresh_session's liveness gates before minting. Without them a
        # stale, unrevoked row whose rolling idle window has lapsed (or whose
        # absolute ceiling was reached) could be rotated into a new id/secret:
        # _create_session resets both expires_at AND created_at, so an expired
        # credential would become usable again and the absolute clock would
        # start over. is_expired fails closed on malformed/unparseable values.
        if is_expired(row.get("expires_at"), now):
            raise TokenExpiredError("Session expired")
        if absolute_session_expired(
            row.get("created_at"),
            dict_config_block(self._config, "sessions").get("absolute_timeout_hours"),
            now,
        ):
            raise TokenExpiredError("Session lifetime exceeded")

        # Recover the plaintext binding context from the old row. Its encrypted
        # blobs are keyed with the OLD id as the AEAD context, so decrypt using
        # that id and then re-encrypt under the new one inside _create_session.
        ip_address: Optional[str] = None
        if row.get("ip_encrypted"):
            try:
                ip_address = self.crypto.decrypt_data(
                    row["ip_encrypted"], context=str(old_session_id)
                )
            except Exception:
                ip_address = None
        user_agent: Optional[str] = None
        if row.get("ua_encrypted"):
            try:
                user_agent = self.crypto.decrypt_data(
                    row["ua_encrypted"], context=str(old_session_id)
                )
            except Exception:
                user_agent = None

        # Revoke first: on any failure below the user has no stale session left
        # (fail closed), and a fresh login mints a brand-new id anyway.
        #
        # The revoke is a liveness CAS, not an unconditional write. The read
        # above and this write are separate statements: a concurrent
        # revocation (admin revoke, logout, logout_all, a 2FA replay family
        # revoke) or another rotation can commit in between. An unconditional
        # revoke let this call mint a fresh successor afterwards -- reviving a
        # credential the other writer had just killed, or handing two
        # concurrent rotations two live successors from one row. Losing the
        # CAS means the row is no longer ours to rotate, so fail closed.
        if not self.revoke_session(user_id, old_session_id, require_live=True):
            raise TokenInvalidError("Session no longer valid")
        # No second verify-cache drop here: revoke_session already invalidated
        # ``token_verify:*`` immediately after its liveness-CAS write. Repeating
        # the whole-namespace flush would run a second SCAN+DEL over the shared
        # keyspace and evict every other user's verdict that was warmed between
        # the two drops, for no extra revocation coverage.

        return self._create_session(
            user_id, row.get("device_id"), ip_address, user_agent
        )
