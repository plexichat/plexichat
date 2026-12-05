"""Regression: admin role descriptions must obey the UI text policy.

The role name was already ``UIText`` (HTML metacharacters and control chars
rejected), but the description was a bare ``str``. It was stored verbatim and
echoed into audit details, so a client could persist HTML/control characters
that no boundary guard would ever catch. ``UIText500`` is the existing policy
type for descriptions/bios; it enforces the same rejection plus the 500-char
ceiling.
"""

from pydantic import ValidationError

from src.api.routes.admin.roles import RoleCreate, RoleUpdate
from src.tests.unit.test_schema_policy_coverage import _policy_name


def test_role_create_description_declares_ui_text_policy():
    assert (_policy_name(RoleCreate.model_fields["description"]) or "").startswith(
        "ui_text"
    )


def test_role_update_description_declares_ui_text_policy():
    assert (_policy_name(RoleUpdate.model_fields["description"]) or "").startswith(
        "ui_text"
    )


def test_role_description_rejects_html_and_control_characters():
    for payload in ("<script>alert(1)</script>", "line\x00break", "\x1b[31mred"):
        try:
            RoleCreate(name="safe", description=payload, permissions={})
        except ValidationError:
            continue
        raise AssertionError(f"accepted unsafe role description: {payload!r}")


def test_role_description_still_accepts_ordinary_text():
    role = RoleCreate(
        name="safe", description="A normal moderator role", permissions={}
    )
    assert role.description == "A normal moderator role"
