"""Tests for re-resolving a secretref database password per connection."""

from src.core.database.engines.postgres import PostgresEngine


def test_password_secretref_resolved_per_call(monkeypatch):
    monkeypatch.setenv("PX_PG_PASSWORD", "first-secret")
    engine = PostgresEngine({"postgres": {"password": "secretref:env:PX_PG_PASSWORD"}})
    assert engine._connect_kwargs()["password"] == "first-secret"

    # Rotating the secret is reflected on the next connection (no caching).
    monkeypatch.setenv("PX_PG_PASSWORD", "rotated-secret")
    assert engine._connect_kwargs()["password"] == "rotated-secret"


def test_literal_password_used_as_is():
    engine = PostgresEngine({"postgres": {"password": "plain-literal"}})
    assert engine._connect_kwargs()["password"] == "plain-literal"
