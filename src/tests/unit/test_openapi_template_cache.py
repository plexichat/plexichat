"""Request-invariant OpenAPI page templates are rendered once, not per call."""

from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse

from src.api.routes.docs import openapi
from src.api.routes.docs.openapi import (
    _SWAGGER_UI_PARAMETERS,
    _build_spec_status_html,
    _decode_html_body,
    _redoc_base_html,
    _swagger_ui_base_html,
)


def test_swagger_base_template_is_cached():
    _swagger_ui_base_html.cache_clear()
    first = _swagger_ui_base_html("/openapi.json", "Plexichat - API", None)
    second = _swagger_ui_base_html("/openapi.json", "Plexichat - API", None)

    assert first == second
    info = _swagger_ui_base_html.cache_info()
    assert info.misses == 1
    assert info.hits == 1


def test_redoc_base_template_is_cached():
    _redoc_base_html.cache_clear()
    first = _redoc_base_html("/openapi.json", "Plexichat - API")
    second = _redoc_base_html("/openapi.json", "Plexichat - API")

    assert first == second
    info = _redoc_base_html.cache_info()
    assert info.misses == 1
    assert info.hits == 1


def test_spec_status_banner_is_cached():
    _build_spec_status_html.cache_clear()
    first = _build_spec_status_html("/openapi.json")
    second = _build_spec_status_html("/openapi.json")

    assert first == second
    info = _build_spec_status_html.cache_info()
    assert info.misses == 1
    assert info.hits == 1


def test_cached_swagger_base_matches_fastapi_template_bytes():
    expected = _decode_html_body(
        get_swagger_ui_html(
            openapi_url="/openapi.json",
            title="Plexichat - API",
            oauth2_redirect_url=None,
            swagger_ui_parameters=_SWAGGER_UI_PARAMETERS,
        ).body
    )

    assert (
        _swagger_ui_base_html("/openapi.json", "Plexichat - API", None) == expected
    )


def test_swagger_parameters_mapping_is_reused(monkeypatch):
    seen = []

    def capture(**kwargs):
        seen.append(kwargs["swagger_ui_parameters"])
        return HTMLResponse("")

    monkeypatch.setattr(openapi, "get_swagger_ui_html", capture)
    _swagger_ui_base_html.cache_clear()
    _swagger_ui_base_html("/one", "t", None)
    _swagger_ui_base_html("/two", "t", None)

    assert len(seen) == 2
    assert seen[0] is seen[1]
