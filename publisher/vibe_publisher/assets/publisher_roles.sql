-- ============================================================================
-- Publisher Role Wiring (applied by vibe-publisher right after platform_bootstrap_v2.sql)
-- ============================================================================
-- Runs on the platform (superuser) connection. `__RUNTIME_ROLE__` is replaced with the
-- strictly validated, quoted IAM DB role of the app's runtime service account.
--
-- Privilege model (Z3 T17):
--   * `vibe_app_owner` (NOLOGIN) owns all app objects; migrations run as this role.
--   * Migrations and seed imports execute over a SEPARATE connection that logs in as the
--     runtime IAM role (non-superuser, no BYPASSRLS). Membership in `vibe_app_owner` is
--     granted only for that window and revoked afterwards, so tenant SQL can never reach
--     superuser context (no `RESET ROLE` / deferred-trigger escalation), and FORCE RLS plus
--     the Ring-1/2 shields apply to every imported row.
--   * `_vibe_publish.schema_migrations` is written only by the platform connection.
-- ============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vibe_app_owner') THEN
        CREATE ROLE vibe_app_owner NOLOGIN NOCREATEROLE NOCREATEDB;
    END IF;
END
$$;

GRANT USAGE, CREATE ON SCHEMA public TO vibe_app_owner;
GRANT USAGE, CREATE ON SCHEMA _vibe_recycle_bin TO vibe_app_owner;

CREATE SCHEMA IF NOT EXISTS _vibe_publish;
REVOKE ALL ON SCHEMA _vibe_publish FROM PUBLIC;
CREATE TABLE IF NOT EXISTS _vibe_publish.schema_migrations (
    filename   TEXT PRIMARY KEY,
    sha256     TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    applied_by TEXT NOT NULL
);
REVOKE ALL ON _vibe_publish.schema_migrations FROM PUBLIC;
-- One-shot seed ledger: a table is imported at most once (re-publishing never duplicates rows).
CREATE TABLE IF NOT EXISTS _vibe_publish.seed_imports (
    table_name  TEXT PRIMARY KEY,
    row_count   INTEGER NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    imported_by TEXT NOT NULL
);
REVOKE ALL ON _vibe_publish.seed_imports FROM PUBLIC;
-- Distributed per-app migration lock (auto-expires after 15m so a crashed pod never wedges an app).
CREATE TABLE IF NOT EXISTS _vibe_publish.publish_lock (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    holder     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON _vibe_publish.publish_lock FROM PUBLIC;

ALTER ROLE __RUNTIME_ROLE__ CONNECTION LIMIT 120;
ALTER ROLE __RUNTIME_ROLE__ SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE __RUNTIME_ROLE__ SET statement_timeout = '30s';
GRANT USAGE ON SCHEMA public TO __RUNTIME_ROLE__;
-- On PostgreSQL 18 managed superusers (CREATEROLE without rolsuper), ALTER DEFAULT PRIVILEGES
-- FOR ROLE requires membership in the target role.
GRANT vibe_app_owner TO CURRENT_USER;
ALTER DEFAULT PRIVILEGES FOR ROLE vibe_app_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO __RUNTIME_ROLE__;
ALTER DEFAULT PRIVILEGES FOR ROLE vibe_app_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO __RUNTIME_ROLE__;

-- Membership exists only during a publish window (granted/revoked by the publisher).
REVOKE vibe_app_owner FROM __RUNTIME_ROLE__;
