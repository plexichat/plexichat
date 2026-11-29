"""Regression: a ratchet encryption failure on edit must fail closed.

``edit_message`` used to wrap the v3 ratchet encryption in a bare
``except Exception`` and silently re-encrypt the edited content with
``encrypt_message`` (the legacy per-message keyring) whenever the ratchet
raised. That keyring key is shared by every message, is never rotated by
ratchet split-on-delete, and is held by any device that once loaded it, so a
ratchet failure downgraded the edit to a scheme a stale device can still
decrypt. The send path has no such fallback. This test pins the edit path to
the same fail-closed behaviour: an encrypt failure aborts the edit and never
writes a legacy envelope.
"""

from __future__ import annotations

from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.messaging.services.message import edit_delete as edit_delete_module
from src.core.messaging.services.message.edit_delete import EditDeleteMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_LICENSED = "src.utils.encryption.channel_ratchet.ratchet_encryption_licensed"


class _Standin(EditDeleteMixin):
    """Minimal service double that reaches the ratchet-encryption branch."""

    def __init__(self, ratchet):
        self._ratchet_manager = ratchet
        self._config = {
            "encrypt_messages": True,
            "edit_window_seconds": 0,
            "max_message_length": 4000,
        }
        self._repo = MagicMock()
        self._repo.get_by_id.return_value = {
            "deleted": 0,
            "conversation_id": 42,
            "author_id": 7,
            "created_at": 1,
            "edited_at": 0,
            "updated_at": 1,
            "content_index": "old-index",
            "metadata": None,
        }
        # Force the non-CAS update branch so the write can be asserted plainly.
        self._repo.update_content_if_revision = None
        self._participant_svc = MagicMock()
        self._participant_svc.is_participant.return_value = True
        self._user_settings_svc = MagicMock()
        self._user_settings_svc.get_message_settings.return_value = SimpleNamespace(
            max_message_length=4000
        )
        self._content_filter_svc = MagicMock()
        self._content_filter_svc.get_filter_settings.return_value = object()
        self._content_filter_svc.validate_content.return_value = SimpleNamespace(
            valid=True,
            sanitized_content="new text",
            issues=[],
            has_spoilers=False,
            has_nsfw=False,
            filtered_words=[],
            embeds=None,
        )

    def _get_config(self, key, default=None):
        return self._config.get(key, default)

    def _get_timestamp(self):
        return 1000

    def get_message(self, user_id, message_id):
        return SimpleNamespace(id=message_id)


def _patches():
    """Patch the boundary helpers so the standin reaches the encryption branch."""
    return (
        patch.object(
            edit_delete_module, "_can_view_conversation_messages", return_value=True
        ),
        patch.object(
            edit_delete_module,
            "_resolve_authoritative_server_scope",
            return_value=None,
        ),
        patch.object(edit_delete_module, "blind_index", return_value="new-index"),
        patch.object(edit_delete_module, "cache_delete"),
        patch.object(edit_delete_module, "cache_set"),
        patch.object(edit_delete_module, "search_index_message"),
        patch(_LICENSED, return_value=True),
    )


def test_ratchet_encrypt_failure_aborts_without_legacy_fallback():
    ratchet = MagicMock()
    ratchet.get_active_interval.return_value = None
    ratchet.encrypt.side_effect = RuntimeError("wrapped ratchet key unavailable")
    svc = _Standin(ratchet)

    with ExitStack() as stack:
        legacy = stack.enter_context(
            patch.object(edit_delete_module, "encrypt_message")
        )
        for ctx in _patches():
            stack.enter_context(ctx)
        with pytest.raises(RuntimeError, match="wrapped ratchet key unavailable"):
            svc.edit_message(7, 123, "new text")

    # No downgrade: neither a legacy envelope nor any persisted write.
    assert legacy.call_count == 0
    assert svc._repo.update_content.call_count == 0
    assert ratchet.encrypt.call_count == 1


def test_ratchet_encrypt_success_still_persists_v3_envelope():
    """Non-vacuity: the same harness writes the ratchet envelope on success."""
    ratchet = MagicMock()
    ratchet.get_active_interval.return_value = None
    ratchet.encrypt.return_value = SimpleNamespace(
        envelope="ENC:3:9:c2FsdA==", interval_id=9
    )
    svc = _Standin(ratchet)

    with ExitStack() as stack:
        legacy = stack.enter_context(
            patch.object(edit_delete_module, "encrypt_message")
        )
        for ctx in _patches():
            stack.enter_context(ctx)
        svc.edit_message(7, 123, "new text")

    assert legacy.call_count == 0
    assert svc._repo.update_content.call_count == 1
    assert svc._repo.update_content.call_args.args[1] == "ENC:3:9:c2FsdA=="
