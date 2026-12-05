# OAuth scopes

OAuth scopes name the data or capabilities an external application requests when a user authorizes it. Scope names are defined and validated in one place, `src/core/applications/oauth/scopes.py`, and the server re-checks them at each step of the application authorization flow. A client cannot grant itself a scope merely by displaying it in its own interface.

> **Two different scope systems.** This page documents **application OAuth** scopes (`identify`, `guilds`, `bot`, ...). The "Sign in with Google / GitHub / Microsoft / GitLab" flow uses a separate, provider-defined scope set (`openid`, `profile`, `read:user`, ...) configured in `src/api/routes/auth/oauth_config.py` and handled in `src/api/routes/auth/oauth.py`. See [Authentication](api/authentication.md) for social login.

## Catalog

`VALID_SCOPES` and `SCOPE_DESCRIPTIONS` in `src/core/applications/oauth/scopes.py` are the source of truth. The in-app reference table is generated directly from those constants by `get_oauth_scopes_docs_data()` in `src/api/routes/docs/dynamic.py`, so it cannot drift from the code.

| Scope | Privileged | Bot required | Description |
|---|---|---|---|
| `applications.commands` | No | No | Create commands in servers you manage |
| `applications.commands.update` | No | No | Update application commands |
| `bot` | No | Yes | Add a bot to a server |
| `email` | No | No | Access your email address |
| `guilds` | No | No | Know what servers you are in |
| `guilds.join` | No | No | Join servers on your behalf |
| `guilds.members.read` | Yes | No | Read your member info in servers |
| `identify` | No | No | Access your username, avatar, and banner |
| `messages.read` | Yes | No | Read your messages |
| `webhook.incoming` | No | No | Create webhooks in channels you manage |

There are 10 valid scopes, 2 privileged scopes, and 1 bot-required scope.

* **Privileged scopes** are `guilds.members.read` and `messages.read`. They expose sensitive data and require review before an application may receive them.
* **`bot`** is the sole member of `BOT_REQUIRED_SCOPES`. It switches the authorization flow to bot installation. When a request contains `bot` and a `permissions` value, the flow validates that value as a decimal permission bitfield (see Validation below).

## Scope strings

* `parse_scopes(scope_string)` splits on whitespace and drops empty tokens. It does **not** validate or de-duplicate.
* `scopes_to_string(scopes)` sorts the scopes alphabetically and joins them with single spaces.
* `has_scope(granted, name)` is a plain membership check and does not normalize its inputs.
* `get_scope_description(name)` returns the entry from `SCOPE_DESCRIPTIONS`, or the scope name itself when the name is unknown.

A scope list may contain at most `MAX_SCOPES_PER_REQUEST` (20) entries. Each scope must match `SCOPE_PATTERN`, `^[a-z][a-z0-9._-]{0,63}$`, and be at most `MAX_SCOPE_LENGTH` (64) characters.

## Validation

Two validators accept a scope list. Server-side code should use the strict one.

| Function | Success | Failure |
|---|---|---|
| `validate_scopes(scopes)` | Returns `(True, [])` | Returns `(False, issues)` and never raises. Reports an empty list, more than 20 entries, unknown names and malformed strings. It does not de-duplicate. |
| `require_valid_scopes(value, field="scopes")` | Returns a de-duplicated list in first-seen order | Raises `HardeningViolation` for `None`, non-iterables, empty lists, oversized lists, control characters, and malformed or unknown names. |
| `require_allowed_scopes(value, field="allowed_scopes")` | Strictly validates an application's granted-scope ceiling | Raises `HardeningViolation`; used for the `allowed_scopes` field when applications are created or updated. |
| `scopes_are_subset(requested, allowed)` | Returns `True` when every requested scope appears in `allowed` | Returns `False`; no exception. |

`validate_permission_string(value, field="permissions")` canonicalizes the optional bot permission bitfield. A non-null value must be a decimal string of at most `MAX_PERMISSION_LENGTH` (20) characters within `0..2**64-1` (`PERMISSION_MAX`); `None` is returned as `"0"`. All of these helpers live in `src/core/applications/oauth/scopes.py`.

### Runnable example

From the repository root, run with `PYTHONPATH=src:. python example.py`:

```python
from src.core.applications.oauth.scopes import (
    parse_scopes,
    validate_scopes,
    require_valid_scopes,
    scopes_to_string,
    has_scope,
)

scopes = parse_scopes("identify guilds email")
print(validate_scopes(scopes))      # (True, [])
print(scopes_to_string(scopes))     # email guilds identify
print(has_scope(scopes, "guilds"))  # True

print(validate_scopes(parse_scopes("identify nope")))
# (False, ['Invalid scopes: nope'])

# The strict API de-duplicates and raises instead of returning issues.
print(require_valid_scopes(["identify", "identify"]))  # ['identify']
```

## Enforcement in the OAuth flow

Requested scopes are checked against both the global catalog and the application's own ceiling in `src/core/applications/oauth/flows.py`:

1. `_require_scopes()` calls `require_valid_scopes()` and translates `HardeningViolation` into `InvalidScopeError`.
2. `_application_allowed_scopes()` reads `app_applications.allowed_scopes`. An empty, absent, or legacy value means the full default set (`sorted(VALID_SCOPES)`); a malformed explicit ceiling fails closed with `InvalidScopeError`.
3. `_require_scopes_for_app()` uses `scopes_are_subset()` and rejects anything outside that ceiling, naming the denied scopes. It is applied when generating authorization URLs, validating authorization requests, and creating authorization codes.
4. Bot installation enforces the same ceiling through `_scopes_within_app_ceiling()` in `src/core/applications/manager/installations.py`.
5. Application registration and updates validate `allowed_scopes` through `require_allowed_scopes()` in `src/api/routes/applications.py`.

Redirect URI safety is a separate control. Application redirect URIs are registered on the application and matched exactly with `require_exact_redirect_match()` before a code is issued and again at exchange. Social-login providers instead use the `oauth.<provider>.allowed_redirect_uris` configuration list and PKCE checks in `src/api/routes/auth/oauth.py`.

## Related pages

* [Permissions](end-user/permissions.md)
* [Authentication](api/authentication.md)
* [Features](features.md)
* [OAuth configuration](client-development/oauth-integration.md)
* [Security guide](security.md)
