"""ReDoc's ``spec-url`` attribute must escape attacker-influenced config values.

The sibling spec-status banner escapes ``openapi_url`` before writing it into
an HTML attribute; the ReDoc widget attribute must apply the same treatment so
a crafted value cannot break out of the attribute and inject a script element.
"""

from starlette.requests import Request

from src.api.routes.docs.openapi import render_redoc_page


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/redoc",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def test_redoc_spec_url_attribute_is_html_escaped():
    payload = 'SEC237xss"><script>SEC237PAYLOAD</script>'
    html = render_redoc_page(_request(), "Plexichat", payload).body.decode("utf-8")

    assert "<script>SEC237PAYLOAD</script>" not in html
    assert 'spec-url="SEC237xss&quot;&gt;&lt;script&gt;' in html
