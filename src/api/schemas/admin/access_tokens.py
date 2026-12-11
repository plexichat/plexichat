"""
Access token schemas.
"""

from typing import List, Optional
from pydantic import BaseModel, Field, ConfigDict
from ..policy_types import UIText


class AccessTokenCreateRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: Optional[UIText] = Field(None, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    token: Optional[str] = Field(None, min_length=32, max_length=128)
    # Step-up re-authentication for a secret-minting mutation. Optional at
    # the schema level so older clients still parse the body and receive a
    # uniform, actionable auth error instead of a 422; the route requires it
    # server-side. Same 200-char ceiling as other admin password fields.
    confirm_password: Optional[str] = Field(None, max_length=200)
    expires_at: Optional[int] = Field(
        None, description="Unix timestamp when token expires"
    )
    scope_mode: str = Field(
        "none",
        pattern="^(none|monitor|enforce)$",
        description="IP scope enforcement mode",
    )


class AccessTokenResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: Optional[str]
    description: Optional[str]
    created_by: Optional[str]
    created_at: int
    first_used_at: Optional[int]
    last_used_at: Optional[int]
    last_used_ip_address: Optional[str]
    last_used_user_agent: Optional[str]
    last_used_path: Optional[str]
    expires_at: Optional[int]
    scope_mode: str
    use_count_total: int
    distinct_ip_count: int
    denied_count_total: int
    revoked: bool
    revoked_at: Optional[int]
    revoked_by: Optional[str]


class AccessTokenCreateResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    token: str
    access_token: AccessTokenResponse


class AccessTokenUpdateRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: Optional[UIText] = Field(None, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    expires_at: Optional[int] = Field(None)
    clear_expiry: bool = Field(False)
    scope_mode: Optional[str] = Field(
        None,
        pattern="^(none|monitor|enforce)$",
        description="IP scope enforcement mode",
    )
    # Step-up re-authentication for a policy-weakening mutation: this
    # route can set scope_mode back to "none" (disabling IP enforcement)
    # or clear/extend expiry, so the route re-verifies the acting admin's
    # current password first, like create/rotate/unrevoke. Optional at
    # the schema level so older clients still parse the body and receive
    # a uniform, actionable auth error (401) instead of a 422; the route
    # requires it server-side. Same 200-char ceiling as every other
    # admin password field so it cannot push an unbounded value into
    # the KDF.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenRotateRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    token: Optional[str] = Field(None, min_length=32, max_length=128)
    # Step-up re-authentication for a secret-minting mutation: the route
    # re-verifies the acting admin's current password before minting a
    # replacement bearer secret. Optional at the schema level so older
    # clients still parse the body and receive a uniform, actionable auth
    # error (401) instead of a 422 schema error; the route requires it
    # server-side. Bound to the same 200-char ceiling as every other admin
    # password field so it cannot push an unbounded value into the KDF.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenRevokeRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # Step-up re-authentication for disabling a bearer secret: revoking a
    # token kills every automation/credential relying on it, exactly like
    # lock-user/force-logout disabling an account, and its inverse
    # (unrevoke) already requires the same fresh-password check. A stolen
    # admin session plus the tokens scope must not be enough to mass-kill
    # credentials (or to revoke and then selectively resurrect via a
    # second stolen-session call sequence). Optional at the schema level
    # so older clients that post no body still parse and receive a uniform
    # 401 step-up error instead of a 422; the route enforces it server-side.
    # Same 200-char ceiling as every other admin password field so it
    # cannot push an unbounded value into the KDF.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenUnrevokeRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # Step-up re-authentication for resurrecting a revoked bearer secret:
    # unrevoking restores the exact credential a prior revocation disabled
    # (often because it leaked), so the route re-verifies the acting admin's
    # current password first, like create/rotate and like unlock-user.
    # Optional at the schema level so older clients that post no body still
    # parse and receive a uniform 401 step-up error instead of a 422; the
    # route enforces it server-side. Same 200-char ceiling as every other
    # admin password field so it cannot push an unbounded value into the KDF.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenScopeCreateRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    scope_type: str = Field(..., pattern="^(ip|cidr)$")
    value: UIText = Field(..., min_length=1, max_length=128)
    # Step-up re-authentication for editing a token's IP allow-list: adding
    # a broad CIDR (or the attacker's own IP) to an enforce-mode token
    # widens where its bearer secret may be used from, the same policy
    # weakening the PATCH step-up guards. Optional at the schema level so
    # older clients still parse and receive a uniform 401 instead of a
    # 422; the route requires it server-side. Same 200-char ceiling as
    # every other admin password field.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenScopeRemoveRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # Step-up re-authentication for removing an IP scope rule: deleting
    # the last scope rule on an enforce-mode token leaves it with no
    # scopes at all, which the verifier treats as unrestricted -- the
    # exact bypass the PATCH step-up guards against scope_mode="none".
    # Optional body so older clients that send no DELETE body still parse
    # and receive a uniform 401 step-up error instead of a 422; the route
    # enforces it server-side. Same 200-char ceiling as every other admin
    # password field.
    confirm_password: Optional[str] = Field(None, max_length=200)


class AccessTokenScopeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scope_type: str
    value: str
    created_by: Optional[str]
    created_at: int


class AccessTokenUsageIPResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ip_address: str
    request_count: int
    denied_count: int
    last_seen_at: Optional[int]


class AccessTokenUsagePathResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    method: Optional[str]
    path: Optional[str]
    request_count: int
    last_seen_at: Optional[int]


class AccessTokenUsageEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    used_at: int
    ip_address: Optional[str]
    method: Optional[str]
    path: Optional[str]
    user_agent: Optional[str]
    allowed: bool
    scope_match: Optional[bool]
    reject_reason: Optional[str]


class AccessTokenDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    access_token: AccessTokenResponse
    scopes: List[AccessTokenScopeResponse]
    recent_events: List[AccessTokenUsageEventResponse]
    top_ips: List[AccessTokenUsageIPResponse]
    top_paths: List[AccessTokenUsagePathResponse]
    total_events: int
    distinct_ip_count: int
    denied_count_total: int
