"""
Email utilities for Plexichat.

Deliberately NOT named ``email.py``: ``src/utils`` is an import root (it is
on ``pytest.ini``'s ``pythonpath``), so a module called ``email`` there
shadows the standard-library ``email`` *package*. Any interpreter that
imports ``smtplib`` before the stdlib package does -- a freshly spawned
``multiprocessing`` child, for one -- then resolves ``email.utils`` back to
this file and dies with ``ModuleNotFoundError: No module named 'email.utils'``,
because this module is not a package.
"""

import re
import smtplib
import ssl
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import utils.logger as logger


# ``email.message.Message.__setitem__`` does NOT reject CR/LF in header values:
# ``msg["To"] = "a@b.com\r\nBcc: attacker@evil.test"`` is serialised as two
# separate headers. Any value that reaches this mailer from an upstream caller
# is therefore a potential header-injection primitive (extra Bcc/Subject/
# Reply-To headers, phishing relay through the server's trusted SMTP account).
# This is the last boundary before the message is handed to smtplib, so enforce
# it here even though the current auth callers happen to pre-validate addresses.
# Tab (0x09) is the only C0 character permitted in an RFC 5322 header value.
_HEADER_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _safe_header(value: object, name: str) -> str:
    """Return a header value that cannot inject additional SMTP headers.

    Raises ``ValueError`` fail-closed on non-strings or embedded control
    characters (CR, LF, NUL, ESC, DEL, ...). Tab is allowed because it is a
    legal part of a folded header value.
    """
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if _HEADER_CONTROL_RE.search(value):
        raise ValueError(f"{name} contains control characters")
    return value


def _close_server(server) -> None:
    """Best-effort, polite teardown of an SMTP session.

    ``quit`` can itself fail (or hang on a half-open socket), so fall back to
    ``close``, which only releases the local socket, and never let teardown
    mask the original outcome.
    """
    try:
        server.quit()
    except Exception:
        try:
            server.close()
        except Exception:
            pass


class SMTPEmailSender:
    """SMTP implementation of the EmailSender protocol.

    A single authenticated SMTP session is kept alive between sends (guarded
    by a lock, because ``smtplib.SMTP`` is not thread-safe). Opening a session
    costs a TCP connect, a STARTTLS handshake and an AUTH exchange; paying that
    once per process instead of once per verification/reset mail is the bulk
    of the send latency. Idle sessions are dropped and retried once when the
    server (or the network) has closed them in the meantime.
    """

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        from_email: str,
        use_tls: bool = True,
    ):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        # Validate the operator-supplied From address once, at construction,
        # so a misconfigured value cannot become an injection vector later.
        self.from_email = _safe_header(from_email, "from_email")
        self.use_tls = use_tls
        # Building an SSL context loads and parses the whole system trust
        # store, which dominates the cost of a short SMTP send. The sender is
        # a long-lived singleton (see server.initializer), so build once and
        # reuse. The cache is per instance, never process-global: no config or
        # credential state can bleed between senders or server workers.
        self._ssl_context: ssl.SSLContext | None = None
        self._ssl_context_lock = threading.Lock()
        # The live SMTP session, if one has been opened and not dropped.
        # ``_connection_lock`` serialises every use of it: smtplib keeps the
        # whole SMTP conversation on one socket and has no internal locking.
        self._connection: smtplib.SMTP | None = None
        self._connection_lock = threading.Lock()

    def _get_ssl_context(self) -> ssl.SSLContext:
        """Return this sender's TLS context, creating it on first use.

        Double-checked locking bounds creation to exactly one context per
        sender even when several request threads send mail concurrently. A
        failed creation is never cached, so a later send simply retries.
        """
        context = self._ssl_context
        if context is None:
            with self._ssl_context_lock:
                context = self._ssl_context
                if context is None:
                    context = ssl.create_default_context()
                    self._ssl_context = context
        return context

    def _open_connection(self) -> smtplib.SMTP:
        """Open, optionally TLS-wrap and authenticate one SMTP session."""
        server = smtplib.SMTP(self.host, self.port)
        try:
            if self.use_tls:
                # Built only when TLS is actually used, then reused on
                # every subsequent connection (see _get_ssl_context).
                server.starttls(context=self._get_ssl_context())
            if self.user and self.password:
                server.login(self.user, self.password)
        except Exception:
            _close_server(server)
            raise
        return server

    def _drop_connection(self, *, polite: bool) -> None:
        """Forget the live session, tearing it down best-effort.

        ``polite`` sends QUIT when the session is believed healthy; the error
        path skips it because talking to a dead server can block on the read.
        """
        server, self._connection = self._connection, None
        if server is None:
            return
        if polite:
            _close_server(server)
            return
        try:
            server.close()
        except Exception:
            pass

    def _connection_for_send(self) -> tuple[smtplib.SMTP, bool]:
        """Return ``(session, reused)``, opening one on first use."""
        server = self._connection
        if server is not None:
            return server, True
        server = self._open_connection()
        self._connection = server
        return server, False

    def close(self) -> None:
        """Close the pooled SMTP session, if any (safe to call repeatedly)."""
        with self._connection_lock:
            self._drop_connection(polite=True)

    def send(self, to: str, subject: str, body: str, html: bool = False) -> bool:
        """
        Send an email via SMTP.

        Args:
            to: Recipient email address
            subject: Email subject
            body: Email body (text or HTML)
            html: Whether the body is HTML

        Returns:
            True if successful, False otherwise
        """
        try:
            # Validate every value that becomes an SMTP header. Without this,
            # a caller passing CRLF in ``to``/``subject`` would let smtplib
            # serialise injected Bcc/Subject headers into the outgoing mail.
            to = _safe_header(to, "to")
            subject = _safe_header(subject, "subject")
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = self.from_email
            msg["To"] = to

            part = MIMEText(body, "html" if html else "plain")
            msg.attach(part)

            with self._connection_lock:
                server, reused = self._connection_for_send()
                try:
                    server.send_message(msg)
                except Exception:
                    # An idle session can be closed by the server or the
                    # network between sends. Drop it; only a *reused* session
                    # is retried, once, on a fresh connection -- a fresh one's
                    # failure is reported as-is. If the disconnect happened
                    # after the server accepted the DATA, the retry can
                    # duplicate the mail; a rare duplicate beats a lost
                    # verification/reset link.
                    self._drop_connection(polite=False)
                    if not reused:
                        raise
                    server, _ = self._connection_for_send()
                    server.send_message(msg)

            logger.info(f"Email sent successfully to {to}: {subject}")
            return True
        except Exception as e:
            logger.error(f"Failed to send email to {to}: {e}")
            return False
