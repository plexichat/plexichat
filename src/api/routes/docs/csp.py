"""Nonce-based Content-Security-Policy for served documentation HTML.

Every documentation surface (the narrative shell, the Swagger/ReDoc
explorers, the environment generator and the WebSocket pages) is HTML that
runs inline bootstrap scripts.  None of those handlers set a CSP, so the API
perimeter stamped its permissive SPA fallback -- ``script-src 'self'
'unsafe-inline' 'unsafe-eval'`` -- onto every docs response.  That is the
widest script policy in the codebase, served from the origin that also hosts
the authenticated admin UI.

The docs HTML is generated server-side and is fully under our control, so it
can carry a per-response nonce instead of ``'unsafe-inline'``/'unsafe-eval'``:
every ``<script>`` tag (inline or CDN) is given the nonce, and
``'strict-dynamic'`` lets those trusted scripts load their own dependencies.
``_is_strict_nonce_csp`` in the response policy recognises this shape and
keeps it instead of downgrading it to the SPA fallback.

Inline event-handler attributes (``onclick=``) cannot be nonce'd, so the
markup no longer uses them: a single wiring script at the end of the document
attaches the same behaviour with ``addEventListener``.
"""

from __future__ import annotations

import base64
import re
import secrets

from fastapi.responses import HTMLResponse

# Matches an opening script tag that does not already carry a nonce. The
# negative lookahead stays inside the tag so a nonce on a *previous* tag can
# never suppress injection into the next one.
_SCRIPT_TAG_WITHOUT_NONCE = re.compile(r"<script\b(?![^>]*\bnonce=)", re.IGNORECASE)

_DOCS_HTML_HEADERS = {"X-Content-Type-Options": "nosniff"}

# Swagger UI and ReDoc are loaded from jsDelivr by FastAPI's stock templates;
# their stylesheets and font files come from the same origin. Only these
# exact origins are allowlisted -- never a scheme or host wildcard.
_DOCS_CDN = "https://cdn.jsdelivr.net"

# Event handlers used to be inline attributes, which a nonce-only script
# policy blocks. This script runs after every page's own bootstrap (it is
# appended at the end of <body>) and re-attaches the same behaviour.
_EVENT_WIRING_SCRIPT = """
<script>
(function () {
    'use strict';
    var categories = document.querySelectorAll('.nav-category');
    for (var i = 0; i < categories.length; i++) {
        categories[i].addEventListener('click', function () {
            var list = this.nextElementSibling;
            if (list) { list.classList.toggle('collapsed'); }
            this.classList.toggle('collapsed');
        });
    }
    var darkToggle = document.getElementById('darkModeToggle');
    if (darkToggle && typeof window.toggleDarkMode === 'function') {
        darkToggle.addEventListener('click', window.toggleDarkMode);
    }
    var retry = document.getElementById('docs-spec-retry');
    if (retry) {
        retry.addEventListener('click', function () { window.location.reload(); });
    }
    var generate = document.getElementById('env-generate');
    if (generate && typeof window.generateEnv === 'function') {
        generate.addEventListener('click', window.generateEnv);
    }
    var copy = document.getElementById('env-copy');
    if (copy && typeof window.copyToClipboard === 'function') {
        copy.addEventListener('click', window.copyToClipboard);
    }
})();
</script>
"""


def generate_docs_csp_nonce() -> str:
    """Return a fresh base64 nonce (same shape as the admin UI's)."""
    return base64.b64encode(secrets.token_bytes(16)).decode("ascii")


def build_docs_csp_header(nonce: str) -> str:
    """Return the nonce-based policy for documentation documents."""
    return (
        "default-src 'self'; "
        f"script-src 'nonce-{nonce}' 'strict-dynamic'; "
        f"style-src 'self' 'unsafe-inline' {_DOCS_CDN}; "
        f"font-src 'self' data: {_DOCS_CDN}; "
        f"img-src 'self' data: {_DOCS_CDN}; "
        "connect-src 'self'; "
        "worker-src 'self' blob:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )


def _inject_event_wiring(html: str) -> str:
    """Append the addEventListener wiring before ``</body>``."""
    if "</body>" in html:
        return html.replace("</body>", f"{_EVENT_WIRING_SCRIPT}</body>", 1)
    return html + _EVENT_WIRING_SCRIPT


def apply_docs_csp(html: str) -> tuple[str, str]:
    """Return ``(html_with_nonce, csp_header)`` for a docs document."""
    nonce = generate_docs_csp_nonce()
    html = _inject_event_wiring(html)
    html = _SCRIPT_TAG_WITHOUT_NONCE.sub(f'<script nonce="{nonce}"', html)
    return html, build_docs_csp_header(nonce)


def docs_html_response(body: str) -> HTMLResponse:
    """Return docs HTML with nosniff and a nonce-based CSP."""
    secured, csp = apply_docs_csp(body)
    return HTMLResponse(
        content=secured,
        media_type="text/html",
        headers={
            **_DOCS_HTML_HEADERS,
            "Content-Security-Policy": csp,
        },
    )
