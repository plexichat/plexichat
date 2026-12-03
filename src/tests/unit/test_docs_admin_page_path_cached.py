"""Admin docs page paths are built once per docs root, not once per request.

Every admin handler used to call ``self._doc_path("<fixed literal>")`` on each
request, allocating an identical Path object each time.  The memoized helper
must build it once per (DOCS_ROOT, relative path) while handing ``_serve_page``
exactly the same path, title and current_path as before.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from src.api.routes.docs.router import admin_pages
from src.api.routes.docs.router.admin_pages import AdminPagesMixin


class _RecordingRouter(AdminPagesMixin):
    def __init__(self, root: Path) -> None:
        self.DOCS_ROOT = root
        self.doc_path_calls: list[str] = []
        self.served: list[tuple[str, str, str]] = []

    def _doc_path(self, relative_path: str) -> Path:
        self.doc_path_calls.append(relative_path)
        return self.DOCS_ROOT / relative_path

    async def _serve_page(self, request, file_path, title, current_path):
        self.served.append((str(file_path), title, current_path))
        return self.served[-1]


def _router(root: str = "/docs-root") -> _RecordingRouter:
    admin_pages._ADMIN_PAGE_PATHS.clear()
    return _RecordingRouter(Path(root))


def test_admin_page_path_built_once_across_requests() -> None:
    router = _router()

    asyncio.run(router.docs_admin(None))
    asyncio.run(router.docs_admin(None))

    assert len(router.doc_path_calls) == 1
    assert router.doc_path_calls == ["admin/index.md"]
    assert router.served[0] == router.served[1]
    assert router.served[0] == (
        "/docs-root/admin/index.md",
        "Admin Documentation",
        "/admin",
    )


def test_all_admin_page_paths_built_once() -> None:
    router = _router()
    handlers = [
        (router.docs_admin, "admin/index.md"),
        (router.docs_admin_hardening, "admin-hardening.md"),
        (router.docs_admin_getting_started, "admin/getting-started.md"),
        (router.docs_admin_approval_workflows, "admin/approval-workflows.md"),
        (router.docs_admin_audit_logging, "admin/audit-logging.md"),
        (router.docs_admin_rbac, "admin/rbac.md"),
        (router.docs_admin_server_management, "admin/server-management.md"),
        (router.docs_admin_operations, "admin/operations.md"),
        (router.docs_admin_troubleshooting, "admin/troubleshooting.md"),
        (router.docs_admin_user_management, "admin/user-management.md"),
        (router.docs_admin_security, "admin/security.md"),
        (router.docs_admin_data_export, "admin/data-export.md"),
        (router.docs_admin_purge_residue_check, "admin/purge-residue-check.md"),
    ]

    for handler, _ in handlers:
        asyncio.run(handler(None))
        asyncio.run(handler(None))

    assert len(router.doc_path_calls) == len(handlers)
    assert router.doc_path_calls == [rel for _, rel in handlers]
    assert len(router.served) == 2 * len(handlers)


def test_cached_path_follows_rebound_docs_root() -> None:
    router = _router()

    asyncio.run(router.docs_admin(None))
    router.DOCS_ROOT = Path("/other-docs")
    asyncio.run(router.docs_admin(None))

    assert len(router.doc_path_calls) == 2
    assert router.served[0][0] == "/docs-root/admin/index.md"
    assert router.served[1][0] == "/other-docs/admin/index.md"
