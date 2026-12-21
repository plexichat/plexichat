"""The nonce stamped into admin markup must be the one in the CSP header.

Admin documents are served with a per-response nonce CSP; the header is built
from ``generate_csp_nonce()`` and the same nonce is handed to the template
loader. The loader validates the nonce before interpolating it into HTML
attributes, so a validator narrower than the generator silently drops it:
``{{ csp_nonce }}`` stays literal, plain ``<script>`` tags are left without a
nonce, and every inline bootstrap is blocked by the header. The validator must
therefore accept the generator's own output -- standard base64, including the
``==`` padding of 16 raw bytes.
"""

from src.api.routes.admin.utils import load_admin_template
from src.utils.security import generate_csp_nonce


def test_generated_nonce_replaces_placeholder_attributes():
    nonce = generate_csp_nonce()
    page = load_admin_template("login.html", csp_nonce=nonce)
    assert "{{ csp_nonce }}" not in page
    assert f'nonce="{nonce}"' in page


def test_generated_nonce_is_stamped_into_plain_script_tags():
    nonce = generate_csp_nonce()
    page = load_admin_template("migrations.html", csp_nonce=nonce)
    assert f'<script nonce="{nonce}">' in page
