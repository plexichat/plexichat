"""An email change must notify the OLD address.

The address change is already a credential transition: sessions, reset
tokens, trusted devices, OAuth links and second factors are retired. But the
legitimate owner gets no signal that the recovery address moved, so a stolen
session plus the account password can change it to an attacker inbox and then
request a password reset, which is mailed to the NEW address. The old-address
notice is the product-level control that closes that silence.

Covered here:
- a successful change mails both the OLD address (notice) and the NEW one
  (verification), and the notice to the OLD address does not repeat the NEW
  address (the old mailbox may no longer be controlled by the owner);
- a same-address resubmission mails nothing;
- a rejected (UNIQUE collision) change mails nothing to the old address;
- a failing NEW-address verification mail does not suppress the notice;
- a failing notice does not undo the durable change.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import UserExistsError
from src.utils import encryption


def _register(auth_manager, label):
    unique = uuid.uuid4().hex[:8]
    name = f"{label}_{unique}"
    email = f"{name}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, email, "TestPass123!")
    return user, email


def _attach_sender(auth_manager, email_sender):
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    email_sender.send.reset_mock()
    return mgr


def _new_email(label):
    return f"{label}_{uuid.uuid4().hex[:8]}@test.local"


@pytest.mark.auth
class TestEmailChangeNotifiesOldAddress:
    def test_change_notifies_old_address_and_verifies_new(
        self, db, auth_manager, email_sender
    ):
        user, old_email = _register(auth_manager, "notice_old")
        _attach_sender(auth_manager, email_sender)
        new_email = _new_email("moved")

        auth_manager.update_user(user.id, email=new_email)

        sent = {call.args[0]: call for call in email_sender.send.call_args_list}
        assert old_email in sent, "old address must be notified"
        assert new_email in sent, "new address must still get the verification mail"

        subject, body = sent[old_email].args[1], sent[old_email].args[2]
        assert "changed" in subject.lower()
        # The old mailbox is no longer the recovery channel: it must not learn
        # the new address (it may be abandoned, shared or compromised).
        assert new_email not in body
        assert "did not" in body.lower()
        assert sent[new_email].args[1] == "Verify Email"

    def test_same_address_resubmission_sends_nothing(
        self, db, auth_manager, email_sender
    ):
        user, email = _register(auth_manager, "notice_same")
        _attach_sender(auth_manager, email_sender)

        auth_manager.update_user(user.id, email=email)

        email_sender.send.assert_not_called()

    def test_rejected_change_does_not_notify_old_address(
        self, db, auth_manager, email_sender
    ):
        first, first_email = _register(auth_manager, "notice_a")
        _second, second_email = _register(auth_manager, "notice_b")
        _attach_sender(auth_manager, email_sender)

        with pytest.raises(UserExistsError):
            auth_manager.update_user(first.id, email=second_email)

        for call in email_sender.send.call_args_list:
            assert call.args[0] != first_email

    def test_notice_sent_even_when_new_address_mail_fails(
        self, db, auth_manager, email_sender
    ):
        user, old_email = _register(auth_manager, "notice_mailfail")
        _attach_sender(auth_manager, email_sender)
        new_email = _new_email("moved")

        def send(to, subject, body, html=None):
            if to == new_email:
                raise RuntimeError("smtp down")
            return True

        email_sender.send.side_effect = send
        auth_manager.update_user(user.id, email=new_email)

        recipients = [call.args[0] for call in email_sender.send.call_args_list]
        assert old_email in recipients

    def test_notice_failure_does_not_undo_change(self, db, auth_manager, email_sender):
        user, old_email = _register(auth_manager, "notice_sendfail")
        _attach_sender(auth_manager, email_sender)
        new_email = _new_email("moved")

        def send(to, subject, body, html=None):
            if to == old_email:
                raise RuntimeError("old inbox unavailable")
            return True

        email_sender.send.side_effect = send
        updated = auth_manager.update_user(user.id, email=new_email)

        assert updated.email == new_email
        row = db.fetch_one(
            "SELECT email_verified FROM auth_users WHERE id = ?", (user.id,)
        )
        assert row["email_verified"] == 0
