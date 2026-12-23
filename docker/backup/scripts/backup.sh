#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/common.sh"

COMMAND="${1:-help}"
shift 2>/dev/null || true

case "$COMMAND" in
  run)
    log_step "Starting backup run"
    START_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    FAILED=0

    run_backup_to_repo "$RESTIC_REPOSITORY" "$RESTIC_PASSWORD" "primary" || FAILED=1

    if [ -n "$BACKUP_SECONDARY_REPO" ]; then
      log_step "Replicating to secondary repository..."
      run_backup_to_repo "$BACKUP_SECONDARY_REPO" "$BACKUP_SECONDARY_PASSWORD" "secondary" || FAILED=1
    fi

    if [ "$FAILED" -eq 0 ]; then
      log_info "Backup completed successfully"
      # Liveness marker consumed by /scripts/healthcheck.sh (compose healthcheck).
      date -u +%s > /tmp/.last_successful_backup
      run_hook "$BACKUP_SUCCESS_HOOK" "success"
    else
      log_error "Backup completed with errors"
      run_hook "$BACKUP_FAILURE_HOOK" "failure"
    fi
    exit "$FAILED"
    ;;

  list)
    restic snapshots "$@"
    ;;

  restore)
    SNAPSHOT="${1:-latest}"
    TARGET="${2:-/restore}"
    # Shift only the arguments that exist: `shift 2` with a single argument
    # fails without shifting and passes the snapshot to restic twice.
    if [ "$#" -ge 2 ]; then shift 2; elif [ "$#" -eq 1 ]; then shift; fi
    log_info "Restoring snapshot $SNAPSHOT to $TARGET"
    exec restic restore "$SNAPSHOT" --target "$TARGET" "$@"
    ;;

  restore-files)
    SNAPSHOT="${1:-latest}"
    TARGET="${2:-/restore}"
    # Shift only the arguments that exist: `shift 2` with a single argument
    # fails without shifting and passes the snapshot to restic twice.
    if [ "$#" -ge 2 ]; then shift 2; elif [ "$#" -eq 1 ]; then shift; fi
    log_info "Restoring files from snapshot $SNAPSHOT to $TARGET"
    exec restic restore "$SNAPSHOT" --target "$TARGET" "$@"
    ;;

  restore-db)
    SNAPSHOT="${1:-latest}"
    # A database restore overwrites live state. Require an explicit operator
    # confirmation: an interactive shell must type it, and non-interactive
    # callers (docker exec has no TTY by default) must set RESTORE_CONFIRM=yes.
    if [ "${RESTORE_CONFIRM:-}" != "yes" ]; then
      if [ -t 0 ]; then
        read -r -p "Restore database from snapshot '$SNAPSHOT'? Type 'yes' to continue: " CONFIRM_ANSWER
        if [ "$CONFIRM_ANSWER" != "yes" ]; then
          log_error "Database restore cancelled"
          exit 1
        fi
      else
        log_error "Refusing to restore the database without confirmation: set RESTORE_CONFIRM=yes"
        exit 1
      fi
    fi

    DB_DUMP_IN_REPO="${BACKUP_DB_DUMP_PATH#/}/plexichat.sql.gz"
    MAX_RESTORE_BYTES="${BACKUP_RESTORE_MAX_BYTES:-10737418240}"
    case "$MAX_RESTORE_BYTES" in
      '' | *[!0-9]* | 0)
        log_error "BACKUP_RESTORE_MAX_BYTES must be a positive integer"
        exit 1
        ;;
    esac

    # Stage the dump in a private directory and validate it completely BEFORE
    # psql is allowed to touch the live database: a truncated or malformed
    # snapshot must never be half-applied.
    RESTORE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/plexichat-restore.XXXXXX")"
    trap 'rm -rf -- "$RESTORE_DIR"' EXIT
    umask 077
    DUMP_GZ="$RESTORE_DIR/plexichat.sql.gz"
    DUMP_SQL="$RESTORE_DIR/plexichat.sql"

    log_info "Restoring database from snapshot $SNAPSHOT..."
    if ! restic dump "$SNAPSHOT" "$DB_DUMP_IN_REPO" > "$DUMP_GZ"; then
      log_error "Snapshot dump could not be read; database untouched"
      exit 1
    fi
    if ! gzip -t "$DUMP_GZ"; then
      log_error "Backup dump is not a valid gzip stream (truncated or corrupt); database untouched"
      exit 1
    fi
    # Bounded decompression: stop one byte past the cap so an oversized dump
    # cannot fill the disk, then reject it below.
    if ! gunzip -c "$DUMP_GZ" | head -c "$((MAX_RESTORE_BYTES + 1))" > "$DUMP_SQL"; then
      log_error "Backup dump exceeds BACKUP_RESTORE_MAX_BYTES ($MAX_RESTORE_BYTES); database untouched"
      exit 1
    fi
    DUMP_SIZE="$(wc -c < "$DUMP_SQL" | tr -d '[:space:]')"
    if [ "$DUMP_SIZE" -gt "$MAX_RESTORE_BYTES" ]; then
      log_error "Backup dump exceeds BACKUP_RESTORE_MAX_BYTES ($MAX_RESTORE_BYTES); database untouched"
      exit 1
    fi
    # Format check: pg_dump plain output opens and closes with these markers,
    # so a dump cut at a statement boundary is still caught.
    if [ "$DUMP_SIZE" -eq 0 ] \
      || ! head -c 4096 "$DUMP_SQL" | grep -q "PostgreSQL database dump" \
      || ! tail -c 4096 "$DUMP_SQL" | grep -q "PostgreSQL database dump complete"; then
      log_error "Backup dump is not a complete PostgreSQL dump; database untouched"
      exit 1
    fi

    RESTORE_OPERATOR="${RESTORE_OPERATOR:-$(id -un 2>/dev/null || echo unknown)}"
    RESTORE_TARGET="${POSTGRES_DBNAME}@db:${POSTGRES_PORT:-5432}"
    audit_restore() {
      local line
      line="AUDIT database-restore result=$1 operator=$RESTORE_OPERATOR snapshot=$SNAPSHOT target=$RESTORE_TARGET size=$DUMP_SIZE at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      log_info "$line"
      if [ -n "${BACKUP_AUDIT_LOG:-}" ]; then
        printf '%s\n' "$line" >> "$BACKUP_AUDIT_LOG" \
          || log_warn "Could not append to BACKUP_AUDIT_LOG"
      fi
    }
    audit_restore started

    export PGPASSWORD="${POSTGRES_PASSWORD}"
    # One transaction: with ON_ERROR_STOP, any error rolls the whole restore
    # back instead of leaving a partially overwritten database.
    if ! psql -h db -p "${POSTGRES_PORT:-5432}" -U "${POSTGRES_USER}" -d "${POSTGRES_DBNAME}" \
      --quiet --no-psqlrc -v ON_ERROR_STOP=1 --single-transaction < "$DUMP_SQL"; then
      audit_restore failed
      log_error "Database restore failed; the transaction was rolled back"
      exit 1
    fi
    audit_restore success
    log_info "Database restore complete"
    ;;

  stats)
    exec restic stats "$@"
    ;;

  init)
    exec restic init
    ;;

  check)
    exec restic check "$@"
    ;;

  unlock)
    exec restic unlock "$@"
    ;;

  help|--help|-h)
    cat << HELPEOF
Usage: backup.sh <command> [args]

Commands:
  run                    Run backup now (called by cron)
  list [opts]            List snapshots (restic snapshots)
  restore <snap> [dir]  Restore all files from snapshot (dir defaults to /restore)
  restore-files <snap> [dir]  Restore files from snapshot (dir defaults to /restore)
  restore-db [snap]     Restore database from snapshot (defaults to latest)
  stats [opts]           Show repository stats
  init                   Initialise restic repository
  check [opts]           Verify repository integrity
  unlock                 Remove stale locks

Environment:
  All config via env vars (see common.sh)
HELPEOF
    ;;

  *)
    log_error "Unknown command: $COMMAND"
    echo "Usage: backup.sh <command> [args]"
    echo "Run 'backup.sh help' for available commands"
    exit 1
    ;;
esac
