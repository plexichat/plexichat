"""
Navigation HTML builders for documentation.

This module handles sidebar and header navigation HTML generation.
"""

import html as html_module

from .config import DocsConfig, NavItem
from .dynamic import get_app_config


def _escape_text(value: object) -> str:
    """Escape a value interpolated into HTML text content."""
    return html_module.escape("" if value is None else str(value), quote=False)


def _escape_attr(value: object) -> str:
    """Escape a value interpolated into a quoted HTML attribute."""
    return html_module.escape("" if value is None else str(value), quote=True)


# Static documentation navigation data. Neither table depends on the
# request, the DocsConfig, or any runtime state: rebuilding a few dozen
# identical NavItem objects and link tuples on every docs request was
# pure overhead. Hoist them to import time; the emitted HTML is unchanged.
_SIDEBAR_CATEGORIES: dict[str, list[NavItem]] = {
    "Guide": [
        NavItem("Home", "/"),
        NavItem("Getting Started", "/getting-started"),
        NavItem("Deployment", "/deployment"),
        NavItem("Security", "/security"),
        NavItem("Keyrings & KEKs", "/keyrings"),
        NavItem("Performance", "/performance"),
        # Configuration is its own section below; listing it here too put
        # two identical links to the same page in the sidebar.
    ],
    "Reference": [
        NavItem("WebSocket Gateway", "/websocket"),
        NavItem("CLI Reference", "/cli/overview"),
        NavItem("Rate Limits", "/rate-limits"),
        NavItem("Error Codes", "/errors"),
        NavItem("Data Types", "/data-types"),
        NavItem("Permissions", "/permissions"),
    ],
    # Every ``docs/api/*.md`` page is served at ``/reference/<name>``, but
    # the sidebar only linked the overview: the per-endpoint reference
    # existed and no page linked to it, so it was reachable only by
    # guessing the URL. One entry per page, in the order the API is used.
    "API Reference": [
        NavItem("Overview", "/reference"),
        NavItem("Authentication", "/reference/authentication"),
        NavItem("Users", "/reference/users"),
        NavItem("Relationships", "/reference/relationships"),
        NavItem("Channels", "/reference/channels"),
        NavItem("Messages", "/reference/messages"),
        NavItem("Reactions", "/reference/reactions"),
        NavItem("Polls", "/reference/polls"),
        NavItem("Servers", "/reference/servers"),
        NavItem("Settings", "/reference/settings"),
        NavItem("Presence", "/reference/presence"),
        NavItem("Notifications", "/reference/notifications"),
        NavItem("Search", "/reference/search"),
        NavItem("Media", "/reference/media"),
        NavItem("Avatars", "/reference/avatars"),
        NavItem("Emojis", "/reference/emojis"),
        NavItem("Soundboard", "/reference/soundboard"),
        NavItem("Webhooks", "/reference/webhooks"),
        NavItem("Voice", "/reference/voice"),
        NavItem("Reports", "/reference/reports"),
        NavItem("Feedback", "/reference/feedback"),
        NavItem("Telemetry", "/reference/telemetry"),
        NavItem("System", "/reference/system"),
        NavItem("Admin", "/reference/admin"),
    ],
    "Configuration": [
        NavItem("Overview", "/configuration"),
        NavItem("Default Reference", "/default-config"),
    ],
    "Admin": [
        NavItem("Admin Overview", "/admin"),
        NavItem("Admin Hardening", "/admin-hardening"),
        NavItem("Getting Started", "/admin/getting-started"),
        NavItem("RBAC System", "/admin/rbac"),
        NavItem("Approval Workflows", "/admin/approval-workflows"),
        NavItem("Audit Logging", "/admin/audit-logging"),
        NavItem("User Management", "/admin/user-management"),
        NavItem("Server Management", "/admin/server-management"),
        NavItem("Operations", "/admin/operations"),
        NavItem("Security", "/admin/security"),
        NavItem("Data Export (DSAR)", "/admin/data-export"),
        NavItem("Purge Residue Check", "/admin/purge-residue-check"),
        NavItem("Troubleshooting", "/admin/troubleshooting"),
    ],
    "Database": [
        NavItem("Migrations Guide", "/migrations"),
        NavItem("Migration Reference", "/migration-reference"),
        NavItem("PostgreSQL Migration", "/deployment/postgres-migration"),
    ],
    "Operations": [
        NavItem("Versioning and Updates", "/deployment/versioning"),
        NavItem("Hardened Deployment", "/deployment/hardened"),
        NavItem("Load Testing & Capacity", "/deployment/load-testing"),
        NavItem("Env Generator", "/deployment/env-generator"),
    ],
}


_RELATED_LINKS: dict[str, list[tuple[str, str]]] = {
    "/": [
        ("Getting Started", "/getting-started"),
        ("Deployment", "/deployment"),
        ("API Reference", "/reference"),
    ],
    "/getting-started": [
        ("Home", "/"),
        ("Deployment", "/deployment"),
        ("Configuration", "/configuration"),
        ("API Reference", "/reference"),
    ],
    "/deployment": [
        ("Home", "/"),
        ("Getting Started", "/getting-started"),
        ("Configuration", "/configuration"),
        ("Docker Deployment", "/deployment/docker"),
        ("Security", "/security"),
    ],
    "/configuration": [
        ("Home", "/"),
        ("Getting Started", "/getting-started"),
        ("Deployment", "/deployment"),
        ("Default Config", "/default-config"),
    ],
    "/reference": [
        ("Home", "/"),
        ("WebSocket", "/websocket"),
        ("Getting Started", "/getting-started"),
    ],
    "/websocket": [
        ("Home", "/"),
        ("API Reference", "/reference"),
        ("Getting Started", "/getting-started"),
    ],
    "/admin": [
        ("Home", "/"),
        ("Getting Started", "/getting-started"),
        ("Deployment", "/deployment"),
        ("Security", "/security"),
    ],
}


def build_sidebar_html(conf: DocsConfig, current_path: str = "") -> str:
    """Build multi-category sidebar HTML with collapsible sections."""

    # A labeled <nav> landmark lets assistive tech find the docs navigation;
    # the surface nav below already uses this pattern.
    html = ['<nav class="sidebar" aria-label="Documentation">']
    html.append('<div class="sidebar-header">')
    html.append(
        f'<a href="{_escape_attr(conf.path)}" class="brand-mark">'
        '<svg class="brand-logo" viewBox="0 0 128 128" width="22" height="22" fill="none" xmlns="http://www.w3.org/2000/svg" style="vertical-align:middle;margin-right:6px">'
        '<path d="M64 16 L104 34 V64 C104 94 82 110 64 116 C46 110 24 94 24 64 V34 Z" fill="#6366f1" opacity="0.12"/>'
        '<path d="M32 40 C48 20, 80 20, 96 40" stroke="#6366f1" stroke-width="4.5" fill="none"/>'
        '<path d="M96 88 C80 108, 48 108, 32 88" stroke="#6366f1" stroke-width="4.5" fill="none"/>'
        '<circle cx="32" cy="64" r="6" fill="#6366f1"/>'
        '<circle cx="96" cy="64" r="6" fill="#6366f1"/>'
        '<circle cx="64" cy="64" r="9" fill="#6366f1"/>'
        "</svg>"
        '<span class="brand-text">Plexichat</span></a>'
    )
    html.append('<span class="sidebar-caption">Documentation</span>')
    html.append(f"<h3>{_escape_text(conf.title)}</h3>")
    html.append(f'<p class="sidebar-description">{_escape_text(conf.description)}</p>')
    html.append("</div>")

    for category, items in _SIDEBAR_CATEGORIES.items():
        html.append(
            f'<div class="nav-category" onclick="toggleNavCategory(this)">{category}</div>'
        )
        html.append('<ul class="nav-list">')
        for item in items:
            is_active = item.path == current_path
            active = "active" if is_active else ""
            # The visual .active class is not announced: aria-current tells
            # screen-reader users which section is the current page.
            aria_current = ' aria-current="page"' if is_active else ""
            html.append(
                f'<li><a href="{_escape_attr(conf.path + item.path)}" class="{active}"'
                f"{aria_current}>{item.label}</a></li>"
            )
        html.append("</ul>")

    html.append("</nav>")
    return "\n".join(html)


def build_surface_nav_html(
    conf: DocsConfig, current_surface: str, in_sidebar: bool = False
) -> str:
    """Build the shared top-level docs surface navigation."""
    try:
        from src.api.config import get_api_config

        api_conf = get_api_config()
        api_paths = {
            "docs_url": api_conf.docs_url or "/docs",
            "redoc_url": api_conf.redoc_url or "/redoc",
            "openapi_url": api_conf.openapi_url or "/openapi.json",
        }
    except Exception:
        api_paths = {
            "docs_url": "/docs",
            "redoc_url": "/redoc",
            "openapi_url": "/openapi.json",
        }

    items = [
        ("Narrative", conf.path, current_surface == "portal"),
        ("Swagger", api_paths["docs_url"], current_surface == "swagger"),
        ("ReDoc", api_paths["redoc_url"], current_surface == "redoc"),
        ("Schema", api_paths["openapi_url"], False),
    ]

    if in_sidebar:
        html = ['<div class="surface-nav">']
        for label, href, active in items:
            if not href:
                continue
            active_class = "active" if active else ""
            html.append(
                f'<a href="{_escape_attr(href)}" class="surface-link {active_class}">{label}</a>'
            )
        html.append("</div>")
        return "\n".join(html)
    else:
        html = ['<nav class="surface-nav" aria-label="Documentation surfaces">']
        for label, href, active in items:
            if not href:
                continue
            active_class = "active" if active else ""
            html.append(
                f'<a href="{_escape_attr(href)}" class="surface-link {active_class}">{label}</a>'
            )
        html.append("</nav>")
        return "\n".join(html)


def build_runtime_pills_html(conf: DocsConfig) -> str:
    """Build runtime endpoint summary pills."""
    app_config = get_app_config()
    # These values can originate from the client-controlled Host header, so
    # escape them even though _runtime_docs_config already validates the host:
    # a bad config value or a future caller must not become an HTML injection.
    base_url = html_module.escape(conf.base_url, quote=True)
    websocket_url = html_module.escape(conf.websocket_url, quote=True)
    pills = [
        f'<span class="runtime-pill">REST {base_url}</span>',
        f'<span class="runtime-pill">Gateway {websocket_url}</span>',
        f'<span class="runtime-pill accent">Version {html_module.escape(str(app_config["version"]), quote=True)}</span>',
    ]
    return f'<div class="runtime-pills">{"".join(pills)}</div>'


def build_shell_header_html(
    conf: DocsConfig,
    current_surface: str,
    page_title: str,
    page_summary: str,
) -> str:
    """Build a branded shell header shared by all docs surfaces."""
    surface_labels = {
        "portal": "Guides",
        "swagger": "OpenAPI Explorer",
        "redoc": "API Reference",
    }
    surface_label = surface_labels.get(current_surface, "Documentation")
    return (
        '<header class="shell-header">'
        '<div class="shell-header-inner">'
        '<div class="shell-brand-block">'
        f'<a href="{_escape_attr(conf.path)}" class="brand-mark">'
        '<svg class="brand-logo" viewBox="0 0 128 128" width="28" height="28" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<path d="M64 16 L104 34 V64 C104 94 82 110 64 116 C46 110 24 94 24 64 V34 Z" fill="#6366f1" opacity="0.12"/>'
        '<path d="M32 40 C48 20, 80 20, 96 40" stroke="#6366f1" stroke-width="4.5" fill="none"/>'
        '<path d="M96 88 C80 108, 48 108, 32 88" stroke="#6366f1" stroke-width="4.5" fill="none"/>'
        '<circle cx="32" cy="64" r="6" fill="#6366f1"/>'
        '<circle cx="96" cy="64" r="6" fill="#6366f1"/>'
        '<circle cx="64" cy="64" r="9" fill="#6366f1"/>'
        "</svg>"
        '<span class="brand-text">Plexichat</span>'
        "</a>"
        f'<span class="surface-badge">{surface_label}</span>'
        f'<h1 class="shell-title">{_escape_text(page_title)}</h1>'
        f'<p class="shell-summary">{_escape_text(page_summary)}</p>'
        "</div>"
        f"{build_surface_nav_html(conf, current_surface, in_sidebar=False)}"
        "</div>"
        "</header>"
    )


def build_footer_html(conf: DocsConfig) -> str:
    """Build footer HTML with runtime info."""
    parts = []
    if conf.features.show_version:
        app_config = get_app_config()
        parts.append(f"<span>API Version: {_escape_text(app_config['version'])}</span>")
    if conf.features.show_last_updated:
        import datetime

        now = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        parts.append(f"<span>Generated: {now}</span>")

    footer_content = " | ".join(parts) if parts else ""

    # Add runtime pills to footer
    runtime_pills = build_runtime_pills_html(conf)

    return (
        f'<footer class="footer">{footer_content}<div class="footer-runtime">{runtime_pills}</div></footer>'
        if footer_content
        else f'<footer class="footer"><div class="footer-runtime">{runtime_pills}</div></footer>'
    )


def build_related_links_html(current_path: str) -> str:
    """Build related links section for better navigation between docs."""

    links = _RELATED_LINKS.get(current_path, [])
    if not links:
        return ""

    parts = [
        '<div class="related-links">',
        "<h4>Related Pages</h4>",
        '<div class="related-links-list">',
    ]
    for label, path in links:
        parts.append(f'<a href="{path}" class="related-link">{label}</a>')
    parts.append("</div></div>")
    return "".join(parts)
