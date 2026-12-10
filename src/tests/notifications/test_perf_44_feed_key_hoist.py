"""PERF-44: a notification feed page resolves the decrypt key once.

Regression guard for the per-row keyring lookup in row serialization: every
encrypted row used to call ``decrypt_data`` without a key, re-entering
``keyring.get_key`` (thread + file lock, keyring lookup, AES-GCM setup) once
per row. The feed now resolves the key once per page and passes it down, while
each row keeps its own AES-GCM tag check with its own nonce and AAD.
"""

import base64


def test_feed_derives_decrypt_key_once_per_request(
    notification_manager,
    auth_manager,
    messaging_manager,
    wired_send_path,
    fake_crypto,
    monkeypatch,
):
    from src.utils import encryption as enc

    owner = auth_manager.register(
        username="perf44owner",
        email="perf44owner@example.com",
        password="TestPass123!",
    )
    target = auth_manager.register(
        username="perf44target",
        email="perf44target@example.com",
        password="TestPass123!",
    )
    dm = messaging_manager.create_dm(owner.id, target.id)
    for i in range(6):
        messaging_manager.send_message(
            owner.id, dm.id, f"<@{target.id}> perf44 body {i}"
        )

    rows = notification_manager._db.fetch_all(
        "SELECT id, content_preview_encrypted FROM notif_notifications "
        "WHERE user_id = ? ORDER BY created_at DESC",
        (target.id,),
    )
    assert len(rows) == 6
    assert all(row["content_preview_encrypted"] for row in rows)

    keyring = enc._get_manager().keyring
    real_get_key = keyring.get_key
    key_lookups = []

    def spy_get_key(version=None):
        key_lookups.append(version)
        return real_get_key(version)

    monkeypatch.setattr(keyring, "get_key", spy_get_key)

    real_decrypt = enc.decrypt_data
    decrypt_calls = []

    def spy_decrypt(data, key=None, context=None):
        decrypt_calls.append((data, key, context))
        return real_decrypt(data, key=key, context=context)

    monkeypatch.setattr(enc, "decrypt_data", spy_decrypt)

    notifications = notification_manager.get_notifications(target.id)

    assert len(notifications) == 6
    # One key derivation for the whole page, not one per row.
    assert len(key_lookups) == 1, key_lookups
    # Every row is still decrypted independently, with the pre-resolved key
    # and its own per-row AAD (context).
    assert len(decrypt_calls) == 6
    assert all(key is not None for _, key, _ in decrypt_calls)
    assert {context for _, _, context in decrypt_calls} == {
        f"notification:{row['id']}" for row in rows
    }

    # Values match the un-hoisted single-row read path exactly.
    baseline = [
        notification_manager.get_notification(row["id"], target.id) for row in rows
    ]
    assert [n.content_preview for n in notifications] == [
        n.content_preview for n in baseline
    ]
    assert all(n.content_preview for n in notifications)


def test_feed_keeps_per_row_integrity_check(
    notification_manager, auth_manager, messaging_manager, wired_send_path, fake_crypto
):
    """A tampered row fails its own tag check without affecting neighbours."""

    owner = auth_manager.register(
        username="perf44iowner",
        email="perf44iowner@example.com",
        password="TestPass123!",
    )
    target = auth_manager.register(
        username="perf44itarget",
        email="perf44itarget@example.com",
        password="TestPass123!",
    )
    dm = messaging_manager.create_dm(owner.id, target.id)
    for i in range(3):
        messaging_manager.send_message(
            owner.id, dm.id, f"<@{target.id}> integrity body {i}"
        )

    rows = notification_manager._db.fetch_all(
        "SELECT id, content_preview_encrypted FROM notif_notifications "
        "WHERE user_id = ? ORDER BY created_at DESC",
        (target.id,),
    )
    assert len(rows) == 3
    tampered_id = rows[0]["id"]
    version = rows[0]["content_preview_encrypted"].split(":", 2)[1]
    # Valid envelope shape, invalid ciphertext/tag: a 12-byte nonce plus a
    # 16-byte tag with no payload still fails AES-GCM authentication.
    bad_blob = "ENC:" + version + ":" + base64.b64encode(b"\x00" * 28).decode("ascii")
    notification_manager._db.execute(
        "UPDATE notif_notifications SET content_preview_encrypted = ? WHERE id = ?",
        (bad_blob, tampered_id),
    )

    notifications = notification_manager.get_notifications(target.id)
    by_id = {n.id: n for n in notifications}
    assert by_id[tampered_id].content_preview == ""
    untampered = [n for n in notifications if n.id != tampered_id]
    # Exact count: the all() below is vacuous on an empty list, so prove the
    # two healthy neighbours really came back before checking them.
    assert len(untampered) == 2
    assert all(n.content_preview for n in untampered)
