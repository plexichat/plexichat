"""Admin 2FA code inputs must declare ``autocomplete="one-time-code"``.

WCAG 1.3.5 (Identify Input Purpose) requires inputs that collect a one-time
code to carry the ``one-time-code`` autocomplete token so password managers
and assistive technology can identify their purpose.  The admin dashboard has
two such fields: the "Disable 2FA" current OTP/backup-code input and the
"Verify 2FA Setup" authenticator-code input.  Pin the rendered HTML so both
carry the token.
"""

from html.parser import HTMLParser

from src.api.routes.admin.utils import load_admin_template


_OTP_INPUT_IDS = ("admin-disable-otp-code", "admin-otp-verify-code")


class _InputSnapshot(HTMLParser):
    """Collect the attributes of every ``<input>`` keyed by its id."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs_by_id: dict[str, list[dict[str, str | None]]] = {}

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag != "input":
            return
        attrs_by_name = dict(attrs)
        element_id = attrs_by_name.get("id")
        if element_id:
            self.inputs_by_id.setdefault(element_id, []).append(attrs_by_name)


def _rendered_dashboard_snapshot() -> _InputSnapshot:
    html_text = load_admin_template("dashboard.html", csp_nonce="test-nonce")
    # Guard against a vacuous pass if the loader ever stops serving the page.
    assert "Access Denied" not in html_text
    assert "Template Error" not in html_text
    assert 'id="admin-user-modal"' in html_text
    snapshot = _InputSnapshot()
    snapshot.feed(html_text)
    return snapshot


def test_admin_2fa_code_inputs_declare_one_time_code_autocomplete() -> None:
    snapshot = _rendered_dashboard_snapshot()

    for element_id in _OTP_INPUT_IDS:
        matches = snapshot.inputs_by_id.get(element_id, [])
        assert len(matches) == 1, (
            f"expected exactly one #{element_id} input in the rendered admin "
            f"dashboard, found {len(matches)}"
        )
        assert matches[0].get("autocomplete") == "one-time-code", (
            f"#{element_id} must declare autocomplete='one-time-code' (WCAG "
            f"1.3.5); got {matches[0].get('autocomplete')!r}"
        )
