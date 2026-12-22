"""Server names are identifiers: invisible format characters must be refused.

``ServerCreateRequest``/``ServerUpdateRequest`` used the legacy UI-text rule
(HTML metacharacters + C0/DEL) while channel names, role names and member
nicknames already ran the shared Unicode rule. A server named with U+202E
(RIGHT-TO-LEFT OVERRIDE) is stored byte-for-byte but *renders* as a different
name in the server rail, so the creator of one server can make it display as
another server's name. On rename the bidi value also passed the schema and was
only rejected by the core validator, which the route maps to a 500 rather than
a 4xx.

Non-vacuous: the ordinary-Unicode case proves the request models accept the
field at all, and the route cases exercise the real HTTP boundary rather than
just the model.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.servers import ServerCreateRequest, ServerUpdateRequest

pytestmark = pytest.mark.security

SPOOFING_VALUES = {
    "right_to_left_override": "evil\u202egnp.exe",
    "embedding_pop": "abc\u202a\u202cdef",
    "isolate_pdi": "abc\u2066\u2069def",
    "left_to_right_mark": "a\u200eb",
    "arabic_letter_mark": "a\u061cb",
    "line_separator": "a\u2028b",
    "c1_next_line": "a\x85b",
    "nul": "a\x00b",
}


@pytest.mark.parametrize("model", [ServerCreateRequest, ServerUpdateRequest])
@pytest.mark.parametrize("value", SPOOFING_VALUES.values(), ids=SPOOFING_VALUES.keys())
def test_server_name_rejects_spoofing_characters(model, value):
    with pytest.raises(ValidationError):
        model(name=value)


@pytest.mark.parametrize("model", [ServerCreateRequest, ServerUpdateRequest])
def test_ordinary_unicode_server_name_is_preserved(model):
    # The rule must not narrow what a server name can contain: accented Latin,
    # CJK and an emoji ZWJ sequence are all ordinary display text.
    name = "Café 日本語 👨\u200d👩\u200d👧"
    assert model(name=name).name == name


def test_bidi_server_name_is_refused_at_the_http_boundary(
    test_client, test_user_with_token
):
    token = test_user_with_token["token"]
    response = test_client.post(
        "/api/v1/servers",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "evil\u202egnp.exe"},
    )
    # The server routes map request-model validation errors to 400.
    assert response.status_code == 400


def test_bidi_server_rename_is_a_4xx_not_a_500(
    test_client, test_user_with_token, test_server
):
    server, _user = test_server
    token = test_user_with_token["token"]
    response = test_client.patch(
        f"/api/v1/servers/{server.id}",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "evil\u202egnp.exe"},
    )
    # Before the schema ran the shared rule this passed validation and was
    # rejected by the core validator, which the route surfaced as a 500.
    assert response.status_code == 400
