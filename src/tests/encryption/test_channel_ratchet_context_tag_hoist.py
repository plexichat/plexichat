"""The immutable ratchet context tag is decoded once at import, not per snapshot."""

from __future__ import annotations

import codecs
import importlib.util
import sys

from src.utils.encryption.channel_ratchet import manager as manager_module
from src.utils.encryption.channel_ratchet.interval import RatchetInterval


def test_context_tag_text_decoded_once_at_import(monkeypatch):
    """Patch the decoder: one call at import, none while building snapshots."""
    tag = manager_module.CONTEXT_TAG
    expected_text = tag.decode("utf-8")
    decode_calls = []
    real_decode = codecs.decode

    def counting_decode(data, encoding="utf-8", errors="strict"):
        if isinstance(data, bytes) and data == tag:
            decode_calls.append(1)
        return real_decode(data, encoding, errors)

    monkeypatch.setattr(codecs, "decode", counting_decode)

    # Import a private copy of the module so the process-wide module (and its
    # class identities) stay untouched, and count the decode at import time.
    name = "src.utils.encryption.channel_ratchet._context_tag_hoist_probe"
    spec = importlib.util.spec_from_file_location(name, manager_module.__file__)
    probe = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, probe)
    spec.loader.exec_module(probe)

    assert decode_calls == [1]

    # Exact bytes/values are preserved: the tag stays bytes for HKDF, and the
    # hoisted text is byte-for-byte the original constant decoded as UTF-8.
    assert probe.CONTEXT_TAG == b"plexichat.channel-message.v3"
    assert probe.CONTEXT_TAG_TEXT == expected_text
    assert probe.CONTEXT_TAG_TEXT == "plexichat.channel-message.v3"

    interval = RatchetInterval(
        interval_id=1,
        conversation_id=42,
        start_message_id=100,
        end_message_id=None,
        start_key=b"k" * 32,
        created_at=0,
        last_message_at=0,
    )
    for _ in range(5):
        snap = probe.ChannelRatchetManager._interval_snapshot(interval)
        assert snap["context_tag"] == expected_text

    assert decode_calls == [1]
