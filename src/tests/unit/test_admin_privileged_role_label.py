"""The privileged admin role selector must carry a correct label association.

The create/edit-admin modal reuses ``#admin-user-role`` for role changes.  Its
visible ``Role`` caption used to be a bare ``<label>`` with no ``for=``, so the
privileged control had no accessible name and an assistive/automated click
could land on the wrong field in the privilege-changing form.  Pin the
rendered HTML so the caption is programmatically bound to the exact select.
"""

from html.parser import HTMLParser

from src.api.routes.admin.utils import load_admin_template


class _FormSnapshot(HTMLParser):
    """Collect element ids and label metadata from rendered admin HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements_by_id: dict[str, list[str]] = {}
        self.labels: list[dict[str, str | None]] = []
        self._open_label: dict[str, str | None] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_by_name = dict(attrs)
        element_id = attrs_by_name.get("id")
        if element_id:
            self.elements_by_id.setdefault(element_id, []).append(tag)
        if tag == "label":
            self._open_label = {"for": attrs_by_name.get("for"), "text": ""}

    def handle_data(self, data: str) -> None:
        if self._open_label is not None:
            self._open_label["text"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "label" and self._open_label is not None:
            self.labels.append(self._open_label)
            self._open_label = None


def _rendered_dashboard_snapshot() -> _FormSnapshot:
    html_text = load_admin_template("dashboard.html", csp_nonce="test-nonce")
    # Guard against a vacuous pass if the loader ever stops serving the page.
    assert "Access Denied" not in html_text
    assert "Template Error" not in html_text
    assert 'id="admin-user-modal"' in html_text
    snapshot = _FormSnapshot()
    snapshot.feed(html_text)
    return snapshot


def test_admin_role_select_is_associated_with_its_role_label() -> None:
    snapshot = _rendered_dashboard_snapshot()

    # The single privileged control must still be present exactly once.
    assert snapshot.elements_by_id.get("admin-user-role") == ["select"]

    matching = [label for label in snapshot.labels if label["for"] == "admin-user-role"]
    assert matching, (
        "the rendered admin modal has no <label for='admin-user-role'>; the "
        "privileged role selector is unlabeled and can be mis-targeted"
    )
    assert any(label["text"].strip().lower() == "role" for label in matching), (
        "the role selector's label must be captioned 'Role' and point at the "
        "exact select being used for the privilege change"
    )
