"""Canary: the live interaction token never reaches a rendered log line.

``Interaction.token`` is the sole bearer credential an anonymous caller
presents to ``/applications/interactions/{token}/callback``. It used to be a
plain dataclass field, so ``repr(interaction)``/``str(interaction)`` -- the
exact shapes produced by ``logger.debug("%s", interaction)`` and by traceback
formatting -- wrote the raw token verbatim. The canary below is logged through
a captured handler and asserted absent, while a non-secret field stays visible
so the assertion cannot pass vacuously.
"""

from __future__ import annotations

import logging

from src.core.applications.models import Interaction, InteractionType

_CANARY_TOKEN = "itx_SUPERSECRET_CANARY_9f4b2a"


def _canary_interaction() -> Interaction:
    return Interaction(
        id=123456789012345678,
        application_id=987654321098765432,
        interaction_type=InteractionType.APPLICATION_COMMAND,
        data=None,
        server_id=111111111111111111,
        channel_id=222222222222222222,
        user_id=333333333333333333,
        token=_CANARY_TOKEN,
        version=1,
        message_id=None,
        locale="en-US",
        server_locale=None,
        created_at=1_700_000_000_000,
    )


def test_interaction_token_absent_from_repr_and_str():
    interaction = _canary_interaction()
    for rendered in (repr(interaction), str(interaction)):
        assert _CANARY_TOKEN not in rendered
        # Non-secret diagnostics survive the redaction.
        assert "Interaction" in rendered
        assert "interaction_type" in rendered
        assert "123456789012345678" in rendered


def test_interaction_token_absent_from_captured_log_output(caplog):
    interaction = _canary_interaction()
    with caplog.at_level(logging.DEBUG):
        logging.getLogger(__name__).debug("handling %s", interaction)

    assert _CANARY_TOKEN not in caplog.text
    # Non-vacuity: the record really carried the interaction object.
    assert "Interaction" in caplog.text
    assert "123456789012345678" in caplog.text
