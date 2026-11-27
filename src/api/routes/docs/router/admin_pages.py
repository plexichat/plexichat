"""
Mixin providing admin documentation page route handlers.
"""

from pathlib import Path
from typing import Dict, Tuple

from fastapi import Request

# Admin page sources are fixed per docs root, but ``_doc_path`` built a fresh
# ``Path`` on every request for the same (root, relative path) pair.  Memoize
# the built path; keep the root in the entry so a rebound ``DOCS_ROOT`` still
# yields its own paths.  The admin page set is fixed and tiny (13 entries).
_ADMIN_PAGE_PATHS: Dict[str, Tuple[Path, Path]] = {}


class AdminPagesMixin:
    def _admin_doc_path(self, relative_path: str) -> Path:
        root = self.DOCS_ROOT
        cached = _ADMIN_PAGE_PATHS.get(relative_path)
        if cached is not None:
            cached_root, path = cached
            if cached_root == root:
                return path
        path = self._doc_path(relative_path)
        _ADMIN_PAGE_PATHS[relative_path] = (root, path)
        return path

    async def docs_admin(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/index.md"),
            "Admin Documentation",
            "/admin",
        )

    async def docs_admin_hardening(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin-hardening.md"),
            "Admin Hardening",
            "/admin-hardening",
        )

    async def docs_admin_getting_started(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/getting-started.md"),
            "Admin Getting Started",
            "/admin/getting-started",
        )

    async def docs_admin_approval_workflows(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/approval-workflows.md"),
            "Approval Workflows",
            "/admin/approval-workflows",
        )

    async def docs_admin_audit_logging(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/audit-logging.md"),
            "Audit Logging",
            "/admin/audit-logging",
        )

    async def docs_admin_rbac(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/rbac.md"),
            "Role-Based Access Control",
            "/admin/rbac",
        )

    async def docs_admin_server_management(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/server-management.md"),
            "Server Management",
            "/admin/server-management",
        )

    async def docs_admin_operations(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/operations.md"),
            "Operations",
            "/admin/operations",
        )

    async def docs_admin_troubleshooting(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/troubleshooting.md"),
            "Troubleshooting",
            "/admin/troubleshooting",
        )

    async def docs_admin_user_management(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/user-management.md"),
            "User Management",
            "/admin/user-management",
        )

    async def docs_admin_security(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/security.md"),
            "Admin Security",
            "/admin/security",
        )

    async def docs_admin_data_export(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/data-export.md"),
            "Data Export (DSAR)",
            "/admin/data-export",
        )

    async def docs_admin_purge_residue_check(self, request: Request):
        return await self._serve_page(
            request,
            self._admin_doc_path("admin/purge-residue-check.md"),
            "Account-Purge Residue Check",
            "/admin/purge-residue-check",
        )
