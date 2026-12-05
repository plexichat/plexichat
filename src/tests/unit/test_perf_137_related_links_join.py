"""PERF-137: related-links HTML is assembled with one join, not in-loop +=.

The builder used to grow ``links_html`` with ``+=`` once per related link.
It now appends each fragment to a list and joins once. These scalar checks
pin identical output for a multi-item input and the absence of in-loop +=.
"""

import ast
import inspect
import textwrap

from src.api.routes.docs import navigation
from src.api.routes.docs.navigation import build_related_links_html


def _old_plus_equals_builder(links):
    """Reference build using the original in-loop += concatenation."""
    out = '<div class="related-links">'
    out += "<h4>Related Pages</h4>"
    out += '<div class="related-links-list">'
    for label, path in links:
        out += f'<a href="{path}" class="related-link">{label}</a>'
    out += "</div></div>"
    return out


def test_join_output_matches_multi_item_plus_equals(monkeypatch):
    links = [
        ("Alpha", "/alpha"),
        ("Beta", "/beta"),
        ("Gamma", "/gamma"),
        ("Delta", "/delta"),
    ]
    monkeypatch.setattr(navigation, "_RELATED_LINKS", {"/here": links})
    actual = build_related_links_html("/here")
    assert actual == _old_plus_equals_builder(links)
    assert actual.count('class="related-link"') == len(links)


def test_builder_has_no_in_loop_plus_equals():
    source = textwrap.dedent(inspect.getsource(build_related_links_html))
    tree = ast.parse(source)
    loops = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While))
    ]
    assert loops, "builder is expected to iterate over the links collection"
    for loop in loops:
        for node in ast.walk(loop):
            assert not (
                isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)
            ), "in-loop += on the built string must be replaced with join"
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        for node in ast.walk(tree)
    ), "builder is expected to assemble fragments with str.join"
