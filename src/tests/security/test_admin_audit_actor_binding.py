"""The shared admin audit sink binds its actor to authenticated request
context, never to a caller-supplied id."""

import hashlib

import src.api as api
import src.api.routes.admin._audit as audit
import src.core.admin.permissions as perm


class _Capture:
    def __init__(self):
        self.admin_id = None

    def __call__(
        self, db, admin_id, action, target_type, target_id, details, ip, *a, **k
    ):
        self.admin_id = admin_id
        return True


def _install(monkeypatch):
    cap = _Capture()
    monkeypatch.setattr(perm, "log_admin_action", cap)
    monkeypatch.setattr(api, "get_db", lambda: object())
    return cap


def _request(user_id=None, verified=None):
    class _Req:
        client = None
        scope = {}
        headers = {}

    r = _Req()
    r.state = type("_State", (), {})()
    if user_id is not None:
        r.state.user = type("_User", (), {"user_id": user_id})()
    if verified is not None:
        r.state._pcs_verified_admin_id = verified
    return r


def test_actor_falls_back_to_caller_without_context(monkeypatch):
    cap = _install(monkeypatch)
    assert audit.log_admin_mutation(_request(), 42, "config.update", "system")
    assert cap.admin_id == 42


def test_actor_bound_to_authenticated_user(monkeypatch):
    cap = _install(monkeypatch)
    assert audit.log_admin_mutation(_request(user_id=7), 999, "config.update", "system")
    assert cap.admin_id == 7


def test_actor_bound_to_credential_verified_admin(monkeypatch):
    cap = _install(monkeypatch)
    token = "sess-token"
    binding = ("bearer", hashlib.sha256(token.encode()).hexdigest())
    req = _request(verified=(binding, 11))
    req.headers = {"Authorization": "Bearer " + token}
    assert audit.log_admin_mutation(req, 999, "config.update", "system")
    assert cap.admin_id == 11
