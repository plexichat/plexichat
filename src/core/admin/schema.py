"""
Admin database schema - Table definitions for admin module.

Tables are auto-created on admin.setup() if they don't exist.
All IDs use Snowflake format for distributed generation.
"""

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Admin users table
CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email TEXT,
    totp_secret TEXT,
    totp_secret_encrypted TEXT,
    totp_enabled INTEGER DEFAULT 0,
    backup_codes TEXT,
    backup_codes_hash TEXT,
    otp_last_used_code TEXT,
    otp_last_used_at INTEGER,
    created_at INTEGER NOT NULL,
    last_login INTEGER,
    must_setup_otp INTEGER DEFAULT 1,
    force_password_change INTEGER NOT NULL DEFAULT 0,
    session_timeout_minutes INTEGER NOT NULL DEFAULT 480,
    max_concurrent_sessions INTEGER NOT NULL DEFAULT 3,
    last_password_change INTEGER
);

-- Admin sessions table
CREATE TABLE IF NOT EXISTS admin_sessions (
    id INTEGER PRIMARY KEY,
    admin_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    -- Last authenticated use, for the documented idle timeout
    -- (admin_ui.security.session.timeout_idle_minutes). NULL on rows minted
    -- before the column existed; readers fall back to created_at.
    last_seen_at INTEGER,
    ip_address TEXT,
    user_agent TEXT,
    FOREIGN KEY (admin_id) REFERENCES admin_users(id)
);

-- Admin sessions indexes
CREATE INDEX IF NOT EXISTS idx_admin_sessions_token ON admin_sessions(token);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id);

-- Admin notes table
CREATE TABLE IF NOT EXISTS admin_notes (
    id INTEGER PRIMARY KEY,
    ticket_id INTEGER NOT NULL,
    admin_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (ticket_id) REFERENCES feedback(id),
    FOREIGN KEY (admin_id) REFERENCES admin_users(id)
);

-- Admin notes indexes
CREATE INDEX IF NOT EXISTS idx_admin_notes_ticket ON admin_notes(ticket_id);
CREATE INDEX IF NOT EXISTS idx_admin_notes_admin ON admin_notes(admin_id);

-- Admin roles table
CREATE TABLE IF NOT EXISTS admin_roles (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    permissions TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by INTEGER NOT NULL,
    updated_at INTEGER,
    is_system INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL DEFAULT 10
);

-- Admin roles indexes
CREATE INDEX IF NOT EXISTS idx_admin_roles_name ON admin_roles(name);
CREATE INDEX IF NOT EXISTS idx_admin_roles_position ON admin_roles(position);

-- Admin role assignments table
CREATE TABLE IF NOT EXISTS admin_role_assignments (
    admin_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    assigned_at INTEGER NOT NULL,
    assigned_by INTEGER NOT NULL,
    PRIMARY KEY (admin_id, role_id)
);

-- Admin role assignments indexes
CREATE INDEX IF NOT EXISTS idx_admin_role_assignments_admin ON admin_role_assignments(admin_id);
CREATE INDEX IF NOT EXISTS idx_admin_role_assignments_role ON admin_role_assignments(role_id);

-- Admin audit log table
CREATE TABLE IF NOT EXISTS admin_audit_log (
    id INTEGER PRIMARY KEY,
    admin_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    target_user_id INTEGER,
    details TEXT,
    ip_address TEXT,
    user_agent TEXT,
    status TEXT NOT NULL DEFAULT 'success',
    created_at INTEGER NOT NULL
);

-- Admin audit log indexes
CREATE INDEX IF NOT EXISTS idx_admin_audit_admin ON admin_audit_log(admin_id);
-- Admin audit history lists one admin's actions newest-first.
CREATE INDEX IF NOT EXISTS idx_admin_audit_admin_created
    ON admin_audit_log(admin_id, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_action ON admin_audit_log(action);
-- The cross-worker tuning audit feed filters by an exact action and pages
-- newest-first. With only single-column indexes the planner finds the matching
-- rows via idx_admin_audit_action and then materialises a temporary B-tree to
-- order them; a composite leading action / trailing created_at index serves
-- the whole query in one ordered scan.
CREATE INDEX IF NOT EXISTS idx_admin_audit_action_created ON admin_audit_log(action, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_target ON admin_audit_log(target_type, target_id);
-- Audit-log list/export searches filter by target_type and page newest-first.
-- idx_admin_audit_target trails with target_id, so every target-filtered page
-- materialises a temporary B-tree to order by created_at. A composite whose
-- trailing column is the sort key serves the whole page in one ordered seek.
CREATE INDEX IF NOT EXISTS idx_admin_audit_target_created ON admin_audit_log(target_type, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_status ON admin_audit_log(status);
-- The stats counts seek a UTC-midnight created_at range and then filter by
-- status or an action-family LIKE. With only the single-column indexes each
-- family count fetched every candidate row from the table to evaluate the LIKE.
-- A composite index with created_at leading keeps the range seek and lets the
-- status/action predicates be evaluated index-only (covering).
CREATE INDEX IF NOT EXISTS idx_admin_audit_created_status_action ON admin_audit_log(created_at, status, action);

-- Admin approvals table
CREATE TABLE IF NOT EXISTS admin_approvals (
    id INTEGER PRIMARY KEY,
    requested_by INTEGER NOT NULL,
    action_type TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    action_details TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    required_approvals INTEGER NOT NULL DEFAULT 2,
    current_approvals INTEGER NOT NULL DEFAULT 0,
    -- JSON list of admin ids that voted (see api/routes/admin/approvals.py).
    -- TEXT, not INTEGER: SQLite stored the JSON in an INTEGER column because it
    -- does not enforce the declared type, while PostgreSQL rejected every vote
    -- with "invalid input syntax for type bigint".
    approved_by TEXT,
    rejected_by INTEGER,
    rejection_reason TEXT,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Admin approvals indexes
CREATE INDEX IF NOT EXISTS idx_admin_approvals_requested ON admin_approvals(requested_by);
CREATE INDEX IF NOT EXISTS idx_admin_approvals_status ON admin_approvals(status);
-- Approval queues filter status and order by created_at.
CREATE INDEX IF NOT EXISTS idx_admin_approvals_status_created
    ON admin_approvals(status, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_approvals_action ON admin_approvals(action_type);
CREATE INDEX IF NOT EXISTS idx_admin_approvals_target ON admin_approvals(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_admin_approvals_expires ON admin_approvals(expires_at);

-- Admin notes versioning table
CREATE TABLE IF NOT EXISTS admin_notes_versioning (
    id INTEGER PRIMARY KEY,
    target_type TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    note_content TEXT NOT NULL,
    note_format TEXT DEFAULT 'plain',
    created_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    version_number INTEGER NOT NULL,
    change_reason TEXT
);

-- Admin notes versioning indexes
CREATE INDEX IF NOT EXISTS idx_admin_notes_target ON admin_notes_versioning(target_type, target_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_notes_version_unique
    ON admin_notes_versioning(target_type, target_id, version_number);
CREATE INDEX IF NOT EXISTS idx_admin_notes_created ON admin_notes_versioning(created_at);
CREATE INDEX IF NOT EXISTS idx_admin_notes_author ON admin_notes_versioning(created_by);

-- Admin approval comments table
CREATE TABLE IF NOT EXISTS admin_approval_comments (
    id INTEGER PRIMARY KEY,
    approval_id INTEGER NOT NULL,
    admin_id INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (approval_id) REFERENCES admin_approvals(id) ON DELETE CASCADE
);

-- Admin approval comments indexes
CREATE INDEX IF NOT EXISTS idx_admin_approval_comments_approval ON admin_approval_comments(approval_id);
CREATE INDEX IF NOT EXISTS idx_admin_approval_comments_admin ON admin_approval_comments(admin_id);

-- System alerts table — unified feed for cross-worker lifecycle events,
-- Valkey connection issues, DB pool alerts, approval requests, and
-- other system-level warnings that operators need visibility into.
-- Displayed in the "Alerts" tab of the admin dashboard.
CREATE TABLE IF NOT EXISTS system_alerts (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    details TEXT,
    target_path TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_system_alerts_source ON system_alerts(source);
CREATE INDEX IF NOT EXISTS idx_system_alerts_severity ON system_alerts(severity);
-- The alerts tab filters severity and orders by created_at.
CREATE INDEX IF NOT EXISTS idx_system_alerts_severity_created
    ON system_alerts(severity, created_at);
CREATE INDEX IF NOT EXISTS idx_system_alerts_type ON system_alerts(event_type);
CREATE INDEX IF NOT EXISTS idx_system_alerts_created ON system_alerts(created_at);
"""


def create_admin_tables(db):
    """Create all admin tables."""
    statements = split_sql_statements(SCHEMA)

    for statement in statements:
        if statement:
            try:
                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                logger.error(f"Failed to execute schema statement: {e}")
                raise

    logger.info("Admin tables created successfully")
