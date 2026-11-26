"""Regression: the state-changing DSAR download GET must reject cross-site calls.

``GET /@me/data-export/{request_id}/download`` calls ``mark_export_downloaded``
after streaming the bytes: a persistent ``UPDATE dsar_requests SET status =
'downloaded'`` plus a DOWNLOADED audit event. The cookie-CSRF gate treats GET as
a safe read and the session cookie is SameSite=Lax (still sent on top-level
cross-site navigations), so a hostile page could downgrade the victim's export
with a mere navigation. The handler now denies the browser-set
``Sec-Fetch-Site: cross-site`` value before touching storage.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.users.dsar import DataExportMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _request(**headers):
    return SimpleNamespace(headers=headers)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("cross-site", True),
        ("CROSS-SITE", True),
        ("same-origin", False),
        ("same-site", False),
        ("none", False),
        (None, False),
    ],
)
def test_cross_site_fetch_marker_is_a_scalar_deny(value, expected):
    headers = {} if value is None else {"sec-fetch-site": value}
    result = DataExportMixin._cross_site_state_change_blocked(_request(**headers))
    assert result is expected


def test_no_request_object_is_not_cross_site():
    assert DataExportMixin._cross_site_state_change_blocked(None) is False


def test_cross_site_download_get_is_rejected_before_any_write():
    with patch("src.api.routes.users.dsar.mark_export_downloaded") as mark_downloaded:
        with patch("src.api.routes.users.dsar.get_request_status") as get_status:
            with pytest.raises(HTTPException) as exc:
                asyncio.run(
                    DataExportMixin().download_data_export(
                        request_id=str(1 << 32),
                        request=_request(**{"sec-fetch-site": "cross-site"}),
                        current_user=SimpleNamespace(user_id=42),
                    )
                )
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    get_status.assert_not_called()
    mark_downloaded.assert_not_called()
