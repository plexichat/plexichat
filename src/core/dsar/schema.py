"""
Schema for DSAR (Data Subject Access Request) module.
GDPR Article 20 Right to Data Portability exports.
"""

from src.core.database.core.schema_splitter import split_sql_statements
import utils.logger as logger

SCHEMA_SQLITE = """
-- DSAR requests table
CREATE TABLE IF NOT EXISTS dsar_requests (
    id BIGINT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at BIGINT NOT NULL,
    completed_at BIGINT,
    expires_at BIGINT,
    claimed_at INTEGER,
    claim_token TEXT,
    format TEXT NOT NULL DEFAULT 'json',
    storage_backend TEXT NOT NULL DEFAULT 'local',
    storage_path TEXT,
    checksum TEXT,
    file_size_bytes BIGINT,
    admin_id BIGINT,
    denial_reason TEXT,
    error_message TEXT,
    metadata TEXT
);

CREATE INDEX IF NOT EXISTS idx_dsar_requests_user ON dsar_requests(user_id);
-- A user's requests are listed by status (pending/approved/...).
CREATE INDEX IF NOT EXISTS idx_dsar_requests_user_status
    ON dsar_requests(user_id, status);
CREATE INDEX IF NOT EXISTS idx_dsar_requests_status ON dsar_requests(status);
CREATE INDEX IF NOT EXISTS idx_dsar_requests_expires ON dsar_requests(expires_at);
-- Expiry sweeps filter status + expires_at.
CREATE INDEX IF NOT EXISTS idx_dsar_requests_status_expires
    ON dsar_requests(status, expires_at);

-- DSAR export manifest
CREATE TABLE IF NOT EXISTS dsar_export_manifest (
    id BIGINT PRIMARY KEY,
    request_id BIGINT NOT NULL,
    table_name TEXT NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    exported_at BIGINT NOT NULL,
    FOREIGN KEY (request_id) REFERENCES dsar_requests(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_dsar_manifest_request ON dsar_export_manifest(request_id);
"""


def create_tables(db) -> None:
    statements = split_sql_statements(SCHEMA_SQLITE)
    for statement in statements:
        converted = (
            db.convert_schema(statement) if hasattr(db, "convert_schema") else statement
        )
        db.execute(converted)

    # Additive migration. ``CREATE TABLE IF NOT EXISTS`` never alters an
    # existing table, so deployments created before the multi-node expiry
    # claim gain its two bookkeeping columns here. Idempotent across boots.
    try:
        checks = (
            ("claimed_at", "ALTER TABLE dsar_requests ADD COLUMN claimed_at INTEGER"),
            ("claim_token", "ALTER TABLE dsar_requests ADD COLUMN claim_token TEXT"),
        )
        if hasattr(db, "column_exists"):
            for column, ddl in checks:
                if not db.column_exists("dsar_requests", column):
                    db.execute(ddl)
    except Exception as exc:
        logger.debug(f"DSAR claim-column migration skipped: {exc}")
