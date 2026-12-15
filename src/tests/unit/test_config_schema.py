"""Tests for config schema derivation and validation."""

from src.config_schema import build_schema, is_production, validate


DEFAULTS = {
    "server": {"host": "127.0.0.1", "port": 8000},
    "admin_ui": {"enabled": True, "nested": {"a": 1}},
}


def test_build_schema_collects_leaves_and_nodes():
    leaves, nodes = build_schema(DEFAULTS)
    assert leaves["server.host"] is str
    assert leaves["server.port"] is int
    assert leaves["admin_ui.nested.a"] is int
    assert "admin_ui" in nodes and "admin_ui.nested" in nodes


def test_validate_clean_document():
    result = validate(DEFAULTS, build_schema(DEFAULTS))
    assert result.ok


def test_validate_type_mismatch():
    doc = {"server": {"host": "x", "port": "not-an-int"}, "admin_ui": {}}
    result = validate(doc, build_schema(DEFAULTS))
    assert any("server.port" in m for m in result.type_mismatches)


def test_validate_unknown_key_reported():
    doc = {"server": {"host": "x", "port": 1, "typo_key": 5}, "admin_ui": {}}
    result = validate(doc, build_schema(DEFAULTS))
    assert "server.typo_key" in result.unknown


def test_validate_allowed_extra_suppresses_unknown():
    doc = {"server": {"host": "x", "port": 1, "injected": 5}, "admin_ui": {}}
    result = validate(doc, build_schema(DEFAULTS), allowed_extra=["server.injected"])
    assert result.unknown == []


def test_validate_allowed_extra_accepts_its_parent_block():
    """An allowed env leaf may arrive inside a block the defaults do not declare.

    ``search.elasticsearch.hosts`` is env-injectable, so the whole
    ``search.elasticsearch`` dict must not be reported as unknown.
    """
    doc = {
        "server": {"host": "x", "port": 1},
        "admin_ui": {},
        "search": {"elasticsearch": {"hosts": ["http://es:9200"]}},
    }
    result = validate(
        doc, build_schema(DEFAULTS), allowed_extra=["search.elasticsearch.hosts"]
    )
    assert result.unknown == []


def test_validate_unrelated_parent_block_still_reported():
    doc = {
        "server": {"host": "x", "port": 1},
        "admin_ui": {},
        "search": {"typo_block": {"hosts": ["http://es:9200"]}},
    }
    result = validate(
        doc, build_schema(DEFAULTS), allowed_extra=["search.elasticsearch.hosts"]
    )
    assert "search.typo_block" in result.unknown


def test_is_production_from_document(monkeypatch):
    # ``is_production`` reports False inside CI by design, and the test job sets
    # CI/GITLAB_CI; clear them so the document itself is what gets parsed.
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITLAB_CI", raising=False)
    assert is_production({"application": {"environment": "production"}}) is True
    assert is_production({"application": {"environment": "development"}}) is False
