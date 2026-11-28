"""SEC-125: read-time redaction on the public bot directory list path.

``list_bot_directory`` derives its free-text ``description`` from the same
``app_bot_profiles.short_description`` / ``description`` columns that the
``get_bot_profile`` detail route scrubs with ``redact_secrets``. A credential
pasted into a profile therefore leaked through the directory listing even
though the detail view scrubbed it. Feed a canary through the list route and
assert it never reaches the response.
"""

import asyncio
from unittest.mock import patch

import src.api.routes.bots as bots_route
from src.core.telemetry.scrubbing import REDACTED

CANARY = "token=SEC125_CANARY_do_not_leak_9f3c"


def test_directory_list_scrubs_canary_from_description():
    payload = {
        "bot_list": [
            {
                "id": 1,
                "name": "Probe Bot",
                "description": CANARY,
                "icon_url": None,
                "bot_id": 2,
                "tags": [],
                "nsfw": False,
            }
        ],
        "total": 1,
    }
    with patch.object(
        bots_route.applications, "get_bot_directory", return_value=payload
    ):
        result = asyncio.run(
            bots_route.list_bot_directory(
                server_id=None, q=None, tag=None, limit=50, offset=0
            )
        )

    assert result.total == 1
    entry = result.bots[0]
    assert CANARY not in (entry.description or ""), (
        "canary secret leaked through the bot directory list read path"
    )
    assert REDACTED in (entry.description or ""), (
        "directory description was not routed through redact_secrets"
    )
