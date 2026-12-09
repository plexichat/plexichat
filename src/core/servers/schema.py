"""
Server database schema - Table definitions for server module.
"""

import hashlib

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Servers table
CREATE TABLE IF NOT EXISTS srv_servers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id INTEGER NOT NULL,
    description_encrypted TEXT,
    icon_url TEXT,
    is_public INTEGER NOT NULL DEFAULT 0,
    default_role_id INTEGER,
    default_channel_id INTEGER,
    system_channel_id INTEGER,
    verification_level INTEGER DEFAULT 0,
    default_message_notifications INTEGER DEFAULT 0,
    max_reactions_per_message INTEGER DEFAULT 20,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted INTEGER DEFAULT 0,
    deleted_at INTEGER,
    metadata TEXT
);

-- Server indexes
CREATE INDEX IF NOT EXISTS idx_srv_servers_owner ON srv_servers(owner_id);
CREATE INDEX IF NOT EXISTS idx_srv_servers_deleted ON srv_servers(deleted);

-- Channel categories table
CREATE TABLE IF NOT EXISTS srv_categories (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    position INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id)
);

-- Category indexes
CREATE INDEX IF NOT EXISTS idx_srv_categories_server ON srv_categories(server_id);

-- Channels table
CREATE TABLE IF NOT EXISTS srv_channels (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL DEFAULT 'text',
    category_id INTEGER,
    position INTEGER DEFAULT 0,
    topic_encrypted TEXT,
    nsfw INTEGER DEFAULT 0,
    slowmode_seconds INTEGER DEFAULT 0,
    read_receipts_enabled INTEGER DEFAULT 1,
    transcript_export_enabled INTEGER DEFAULT 1,
    conversation_id INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted INTEGER DEFAULT 0,
    deleted_at INTEGER,
    metadata TEXT,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    FOREIGN KEY (category_id) REFERENCES srv_categories(id)
);

-- Channel indexes
CREATE INDEX IF NOT EXISTS idx_srv_channels_server ON srv_channels(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_channels_category ON srv_channels(category_id);
CREATE INDEX IF NOT EXISTS idx_srv_channels_conversation ON srv_channels(conversation_id);
CREATE INDEX IF NOT EXISTS idx_srv_channels_deleted ON srv_channels(deleted);
-- The channel list scopes by server_id + deleted and orders by position on
-- every guild/channel view (get_channels/_get_channels_cached). The
-- single-column indexes leave a temporary B-tree for that sort; this composite
-- serves the filter and the order in one ordered scan.
CREATE INDEX IF NOT EXISTS idx_srv_channels_server_deleted_position
    ON srv_channels(server_id, deleted, position);

-- Channel topic history: one immutable row per recorded topic change, so a
-- channel's earlier topics survive an overwrite or a clear (empty string).
-- ``topic_encrypted`` mirrors srv_channels.topic_encrypted: ciphertext when
-- description encryption is enabled, plaintext otherwise.
CREATE TABLE IF NOT EXISTS srv_channel_topic_history (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    topic_encrypted TEXT,
    changed_by INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    FOREIGN KEY (channel_id) REFERENCES srv_channels(id) ON DELETE CASCADE,
    FOREIGN KEY (changed_by) REFERENCES auth_users(id) ON DELETE CASCADE
);

-- History reads filter one channel and order newest-first; the composite
-- serves the filter and the order in one scan, and also backs the per-channel
-- prune that keeps the newest entries bounded.
CREATE INDEX IF NOT EXISTS idx_srv_channel_topic_history_channel
    ON srv_channel_topic_history(channel_id, changed_at);

-- Roles table
CREATE TABLE IF NOT EXISTS srv_roles (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    permissions TEXT,
    color TEXT,
    hoist INTEGER DEFAULT 0,
    mentionable INTEGER DEFAULT 0,
    position INTEGER DEFAULT 0,
    is_default INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted INTEGER DEFAULT 0,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id)
);

-- Role indexes
CREATE INDEX IF NOT EXISTS idx_srv_roles_server ON srv_roles(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_roles_default ON srv_roles(is_default);
CREATE INDEX IF NOT EXISTS idx_srv_roles_position ON srv_roles(server_id, position);

-- Members table
CREATE TABLE IF NOT EXISTS srv_members (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    nickname TEXT,
    joined_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    muted INTEGER DEFAULT 0,
    deafened INTEGER DEFAULT 0,
    inviter_id INTEGER,
    -- Timeout (013)
    timeout_until BIGINT,
    timeout_reason TEXT,
    -- Temporary-invite membership (Agent 16 F9): set when the member joined
    -- via a temporary invite; cleared when they are granted a role.
    is_temporary INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    UNIQUE(server_id, user_id)
);

-- Member indexes
CREATE INDEX IF NOT EXISTS idx_srv_members_server ON srv_members(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_members_user ON srv_members(user_id);

-- Member roles junction table
CREATE TABLE IF NOT EXISTS srv_member_roles (
    id INTEGER PRIMARY KEY,
    member_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    assigned_at INTEGER NOT NULL,
    assigned_by INTEGER,
    FOREIGN KEY (member_id) REFERENCES srv_members(id),
    FOREIGN KEY (role_id) REFERENCES srv_roles(id),
    UNIQUE(member_id, role_id)
);

-- Member roles indexes
CREATE INDEX IF NOT EXISTS idx_srv_member_roles_member ON srv_member_roles(member_id);
CREATE INDEX IF NOT EXISTS idx_srv_member_roles_role ON srv_member_roles(role_id);

-- Channel permission overrides table
CREATE TABLE IF NOT EXISTS srv_channel_overrides (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    target_type TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    allow TEXT,
    deny TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (channel_id) REFERENCES srv_channels(id),
    UNIQUE(channel_id, target_type, target_id)
);

-- Override indexes
CREATE INDEX IF NOT EXISTS idx_srv_overrides_channel ON srv_channel_overrides(channel_id);
CREATE INDEX IF NOT EXISTS idx_srv_overrides_target ON srv_channel_overrides(target_type, target_id);

-- Invites table. ``code`` holds a SHA-256 digest of the bearer code, never
-- the raw code itself (same digest as src.core.auth.tokens.hash_token).
CREATE TABLE IF NOT EXISTS srv_invites (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    server_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    inviter_id INTEGER NOT NULL,
    max_age INTEGER DEFAULT 86400,
    max_uses INTEGER DEFAULT 0,
    uses INTEGER DEFAULT 0,
    temporary INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked INTEGER DEFAULT 0,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    FOREIGN KEY (channel_id) REFERENCES srv_channels(id)
);

-- Invite indexes
CREATE INDEX IF NOT EXISTS idx_srv_invites_code ON srv_invites(code);
CREATE INDEX IF NOT EXISTS idx_srv_invites_server ON srv_invites(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_invites_channel ON srv_invites(channel_id);
-- The server invite list filters by (server_id, revoked) and pages
-- newest-first by created_at; the single-column server index finds the rows
-- but forces a temporary sort B-tree on every page.
CREATE INDEX IF NOT EXISTS idx_srv_invites_server_revoked_created
    ON srv_invites(server_id, revoked, created_at);
-- The live-invite quota counts (per inviter and per server) filter by
-- (scope, revoked, expires_at) on every mint; without these covering
-- indexes the inviter count full-scans srv_invites and the server
-- count fetches table rows only to test expires_at.
CREATE INDEX IF NOT EXISTS idx_srv_invites_inviter_revoked_expires
    ON srv_invites(inviter_id, revoked, expires_at);
CREATE INDEX IF NOT EXISTS idx_srv_invites_server_revoked_expires
    ON srv_invites(server_id, revoked, expires_at);

-- Bans table
CREATE TABLE IF NOT EXISTS srv_bans (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    banned_by INTEGER NOT NULL,
    reason TEXT,
    reason_encrypted TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    UNIQUE(server_id, user_id)
);

-- Ban indexes
CREATE INDEX IF NOT EXISTS idx_srv_bans_server ON srv_bans(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_bans_user ON srv_bans(user_id);

-- Audit log table
CREATE TABLE IF NOT EXISTS srv_audit_log (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    changes TEXT,
    changes_encrypted TEXT,
    reason TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id)
);

-- Audit log indexes
CREATE INDEX IF NOT EXISTS idx_srv_audit_server ON srv_audit_log(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_audit_action ON srv_audit_log(action);
CREATE INDEX IF NOT EXISTS idx_srv_audit_created ON srv_audit_log(created_at);

-- Scheduled events table
CREATE TABLE IF NOT EXISTS srv_scheduled_events (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    creator_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    event_type TEXT NOT NULL DEFAULT 'voice',
    channel_id INTEGER,
    location TEXT,
    start_time INTEGER NOT NULL,
    end_time INTEGER,
    timezone TEXT DEFAULT 'UTC',
    status TEXT NOT NULL DEFAULT 'scheduled',
    image_url TEXT,
    interested_count INTEGER DEFAULT 0,
    going_count INTEGER DEFAULT 0,
    rrule TEXT,
    parent_event_id INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    FOREIGN KEY (channel_id) REFERENCES srv_channels(id),
    FOREIGN KEY (parent_event_id) REFERENCES srv_scheduled_events(id)
);

-- Scheduled events indexes
CREATE INDEX IF NOT EXISTS idx_srv_events_server ON srv_scheduled_events(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_events_status ON srv_scheduled_events(status);
CREATE INDEX IF NOT EXISTS idx_srv_events_start ON srv_scheduled_events(start_time);
CREATE INDEX IF NOT EXISTS idx_srv_events_parent ON srv_scheduled_events(parent_event_id);
-- The server event list is also read without a status filter (every event,
-- paged by start_time). The (server_id, status, start_time) index cannot give
-- an ordered start_time when status is unconstrained, so it temp-sorts; this
-- leading-prefix index serves that path in one ordered scan.
CREATE INDEX IF NOT EXISTS idx_srv_events_server_start ON srv_scheduled_events(server_id, start_time);

-- Event RSVPs table
CREATE TABLE IF NOT EXISTS srv_event_rsvps (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'interested',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (event_id) REFERENCES srv_scheduled_events(id),
    UNIQUE(event_id, user_id)
);

-- Event RSVPs indexes
CREATE INDEX IF NOT EXISTS idx_srv_rsvps_event ON srv_event_rsvps(event_id);
CREATE INDEX IF NOT EXISTS idx_srv_rsvps_user ON srv_event_rsvps(user_id);
-- RSVP lists are paged oldest-first by created_at; the single-column event
-- index finds the rows but forces a temporary sort B-tree on every read.
CREATE INDEX IF NOT EXISTS idx_srv_event_rsvps_event_created ON srv_event_rsvps(event_id, created_at);

-- Server templates table
CREATE TABLE IF NOT EXISTS srv_templates (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    creator_id INTEGER NOT NULL,
    source_server_id INTEGER,
    code TEXT NOT NULL UNIQUE,
    usage_count INTEGER DEFAULT 0,
    is_public INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (source_server_id) REFERENCES srv_servers(id)
);

-- Templates indexes
CREATE INDEX IF NOT EXISTS idx_srv_templates_code ON srv_templates(code);
CREATE INDEX IF NOT EXISTS idx_srv_templates_creator ON srv_templates(creator_id);
CREATE INDEX IF NOT EXISTS idx_srv_templates_public ON srv_templates(is_public);

-- Template data table
CREATE TABLE IF NOT EXISTS srv_template_data (
    id INTEGER PRIMARY KEY,
    template_id INTEGER NOT NULL UNIQUE,
    channels TEXT,
    categories TEXT,
    roles TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (template_id) REFERENCES srv_templates(id)
);

-- Template data indexes
CREATE INDEX IF NOT EXISTS idx_srv_template_data_template ON srv_template_data(template_id);

-- Welcome screens table
CREATE TABLE IF NOT EXISTS srv_welcome_screens (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL UNIQUE,
    description TEXT,
    enabled INTEGER DEFAULT 1,
    welcome_channels TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id)
);

-- Welcome screens indexes
CREATE INDEX IF NOT EXISTS idx_srv_welcome_server ON srv_welcome_screens(server_id);

-- Onboarding steps table
CREATE TABLE IF NOT EXISTS srv_onboarding_steps (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    step_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    position INTEGER DEFAULT 0,
    required INTEGER DEFAULT 0,
    options TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id)
);

-- Onboarding steps indexes
CREATE INDEX IF NOT EXISTS idx_srv_onboarding_server ON srv_onboarding_steps(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_onboarding_position ON srv_onboarding_steps(server_id, position);

-- Onboarding progress table
CREATE TABLE IF NOT EXISTS srv_onboarding_progress (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    completed_steps TEXT,
    completed INTEGER DEFAULT 0,
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    FOREIGN KEY (server_id) REFERENCES srv_servers(id),
    UNIQUE(server_id, user_id)
);

-- Onboarding progress indexes
CREATE INDEX IF NOT EXISTS idx_srv_progress_server ON srv_onboarding_progress(server_id);
CREATE INDEX IF NOT EXISTS idx_srv_progress_user ON srv_onboarding_progress(user_id);
"""


def _server_member_column_exists(db, column: str) -> bool:
    """Whether ``srv_members`` already has *column* on the connected dialect."""
    checker = getattr(db, "column_exists", None)
    if callable(checker):
        try:
            return bool(checker("srv_members", column))
        except Exception:
            return False
    try:
        if getattr(db, "type", None) == "postgres":
            rows = db.fetch_all(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'srv_members'"
            )
        else:
            rows = db.fetch_all("PRAGMA table_info(srv_members)")
    except Exception:
        return False
    return column in {row["name"] for row in rows}


def hash_legacy_invite_codes(db) -> None:
    """Hash pre-existing plaintext ``srv_invites.code`` values in place.

    A digest is 64 lowercase hex characters; legacy codes are urlsafe tokens
    (22 characters, or the older 8-12 character shapes), so length is an
    unambiguous discriminator and the pass is idempotent. Because every
    lookup hashes the presented code, links already issued with a plaintext
    code keep working once their row is converted.
    """
    if not callable(getattr(db, "fetch_all", None)) or not callable(
        getattr(db, "execute", None)
    ):
        return
    try:
        rows = db.fetch_all("SELECT id, code FROM srv_invites WHERE length(code) <> 64")
    except Exception as exc:
        logger.debug(f"srv_invites.code hash migration skipped: {exc}")
        return
    for row in rows or []:
        try:
            raw = row["code"]
            if not isinstance(raw, str) or len(raw) == 64:
                continue
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            db.execute(
                "UPDATE srv_invites SET code = ? WHERE id = ? AND code = ?",
                (digest, row["id"], raw),
            )
        except Exception as exc:
            logger.debug(f"srv_invites.code hash migration row skipped: {exc}")


def create_tables(db):
    """Create all server tables."""
    statements = split_sql_statements(SCHEMA)

    for statement in statements:
        if statement:
            try:
                # Convert schema types for PostgreSQL compatibility (INTEGER -> BIGINT, etc.)
                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                logger.error(f"Failed to execute schema statement: {e}")
                raise

    # Additive migration: ``CREATE TABLE IF NOT EXISTS`` does not add columns
    # to pre-existing tables, so upgrade older databases explicitly.
    #
    # The column is probed first because a duplicate-column ALTER is not
    # harmless on Postgres: the driver rolls the statement's transaction back,
    # which discards the ``CREATE TABLE``s this function has already executed
    # in it. That used to surface far away, as migration 000 failing with
    # "relation auth_users does not exist" on a fresh install.
    if not _server_member_column_exists(db, "is_temporary"):
        try:
            db.execute(
                "ALTER TABLE srv_members ADD COLUMN is_temporary INTEGER DEFAULT 0"
            )
        except Exception as e:
            logger.debug(f"srv_members.is_temporary migration skipped: {e}")

    # Convert any plaintext invite codes written by older builds. Idempotent.
    hash_legacy_invite_codes(db)

    logger.info("Server tables created successfully")
