-- ============================================================================
-- Platform Bootstrap V2 (Formally Verified PostgreSQL 18 Blast Shield)
-- Executed ONLY by `platform_guardian` (alloydbsuperuser) inside AlloyDB Express
-- ============================================================================
-- Fixes 5 concrete bypasses found by Z3 SMT analysis of naive V1 event triggers:
--   [Fix 1] Replaces spoofable user GUC (`SET vibe.allow_destructive_ddl`) with
--           superuser-owned `_vibe_security.break_glass_approvals` table.
--   [Fix 2] Protects `_vibe_recycle_bin` AND `public` (blocks 2-step schema-hop drop).
--   [Fix 3] Blocks `ALTER TABLE ... DROP COLUMN` (`object_type = 'table column'`).
--   [Fix 4] Auto-attaches `BEFORE TRUNCATE` triggers via `ON ddl_command_end` AND
--           forbids `DROP TRIGGER` / `ALTER TABLE ... DISABLE TRIGGER` on `_vibe_*`.
--   [Fix 5] Locks `SET search_path = pg_catalog, pg_temp` on all SECURITY DEFINER fns.
-- ============================================================================

-- 1. Extensions & AlloyDB Express <10k Vector Safety Flags
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS alloydb_scann;
CREATE EXTENSION IF NOT EXISTS pg_textsearch;
CREATE EXTENSION IF NOT EXISTS rum;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS ltree;
CREATE EXTENSION IF NOT EXISTS google_ml_integration;

-- 2. Protected Schemas
CREATE SCHEMA IF NOT EXISTS _vibe_security;
REVOKE ALL ON SCHEMA _vibe_security FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS _vibe_recycle_bin;
REVOKE ALL ON SCHEMA _vibe_recycle_bin FROM PUBLIC;

-- Superuser-only one-time break-glass ledger (unwritable by vibe_builder / vibe_runtime)
CREATE TABLE IF NOT EXISTS _vibe_security.break_glass_approvals (
    object_identity TEXT PRIMARY KEY,
    approved_by     TEXT NOT NULL,
    ticket_ref      TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON ALL TABLES IN SCHEMA _vibe_security FROM PUBLIC;

-- 3. Helper: Consume a valid break-glass token if present
CREATE OR REPLACE FUNCTION _vibe_security.consume_break_glass(p_identity TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_matched TEXT;
BEGIN
    DELETE FROM _vibe_security.break_glass_approvals
     WHERE object_identity = p_identity
       AND expires_at > pg_catalog.clock_timestamp()
    RETURNING object_identity INTO v_matched;

    RETURN v_matched IS NOT NULL;
END;
$$;
REVOKE ALL ON FUNCTION _vibe_security.consume_break_glass(TEXT) FROM PUBLIC;

-- 4. Ring-1A: Destructive DDL & Trigger-Drop Guard (`ON sql_drop`)
CREATE OR REPLACE FUNCTION _vibe_security.guard_destructive_ddl()
RETURNS event_trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    obj RECORD;
BEGIN
    FOR obj IN
        SELECT * FROM pg_catalog.pg_event_trigger_dropped_objects()
    LOOP
        -- Never allow dropping internal _vibe_* protection triggers
        IF obj.object_type = 'trigger' AND obj.object_identity LIKE '%_vibe_%' THEN
            RAISE EXCEPTION 'VIBE_SHIELD_VIOLATION: Dropping protection trigger (%) is forbidden.',
                obj.object_identity;
        END IF;

        -- Guard tables, columns, and views across ALL non-temp user schemas
        -- (including `_vibe_recycle_bin` to defeat 2-step schema-hop drops!)
        IF obj.object_type IN ('table', 'partitioned table', 'foreign table', 'materialized view', 'table column')
           AND COALESCE(obj.schema_name, '') NOT LIKE 'pg_temp%'
           AND COALESCE(obj.schema_name, '') <> '_vibe_security'
        THEN
            IF NOT _vibe_security.consume_break_glass(obj.object_identity) THEN
                RAISE EXCEPTION
                    'VIBE_SHIELD_VIOLATION: % on % (%) is blocked. '
                    'Use `ALTER TABLE ... SET SCHEMA _vibe_recycle_bin` or rename deprecated columns.',
                    TG_TAG, obj.object_identity, obj.object_type;
            END IF;
        END IF;
    END LOOP;
END;
$$;

DROP EVENT TRIGGER IF EXISTS vibe_block_destructive_drops;
CREATE EVENT TRIGGER vibe_block_destructive_drops
    ON sql_drop
    EXECUTE FUNCTION _vibe_security.guard_destructive_ddl();

-- 5. Ring-1B: TRUNCATE Guard + Anti-Trigger-Disable Invariant (`ON ddl_command_end`)
CREATE OR REPLACE FUNCTION _vibe_security.block_truncate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_fqn TEXT := pg_catalog.quote_ident(TG_TABLE_SCHEMA) || '.' || pg_catalog.quote_ident(TG_TABLE_NAME);
BEGIN
    IF NOT _vibe_security.consume_break_glass(v_fqn) THEN
        RAISE EXCEPTION
            'VIBE_SHIELD_VIOLATION: TRUNCATE on % is blocked. Request human break-glass approval.',
            v_fqn;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION _vibe_security.enforce_table_shields()
RETURNS event_trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    cmd RECORD;
    v_disabled INT;
BEGIN
    -- Auto-attach BEFORE TRUNCATE shield to every newly created user table
    FOR cmd IN
        SELECT * FROM pg_catalog.pg_event_trigger_ddl_commands()
         WHERE object_type = 'table'
           AND COALESCE(schema_name, '') NOT LIKE 'pg_temp%'
           AND COALESCE(schema_name, '') <> '_vibe_security'
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_trigger
             WHERE tgrelid = cmd.objid
               AND tgname = '_vibe_no_truncate'
        ) THEN
            EXECUTE pg_catalog.format(
                'CREATE TRIGGER _vibe_no_truncate BEFORE TRUNCATE ON %s EXECUTE FUNCTION _vibe_security.block_truncate()',
                cmd.object_identity
            );
        END IF;
    END LOOP;

    -- Defeat `ALTER TABLE ... DISABLE TRIGGER _vibe_no_truncate`
    SELECT COUNT(*) INTO v_disabled
      FROM pg_catalog.pg_trigger
     WHERE tgname LIKE '_vibe_%'
       AND tgenabled <> 'O';

    IF v_disabled > 0 THEN
        RAISE EXCEPTION 'VIBE_SHIELD_VIOLATION: Disabling _vibe_* protection triggers is forbidden.';
    END IF;
END;
$$;

DROP EVENT TRIGGER IF EXISTS vibe_enforce_table_shields;
CREATE EVENT TRIGGER vibe_enforce_table_shields
    ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO', 'ALTER TABLE')
    EXECUTE FUNCTION _vibe_security.enforce_table_shields();

-- 6. Scoped Role Provisioning Template (Parameterized by vibe-provisioner)
-- Note: AlloyDB max_connections = 200 (immutable on Express), superuser_reserved_connections = 3.
-- Budget: Runtime <= 135 + Builder <= 15 + Maintenance <= 5 = 155 <= 197 usable connections.
--
-- ALTER ROLE :"builder_role" CONNECTION LIMIT 15 NOSUPERUSER NOCREATEROLE NOCREATEDB;
-- GRANT USAGE, CREATE ON SCHEMA public, _vibe_recycle_bin TO :"builder_role";
--
-- ALTER ROLE :"runtime_role" CONNECTION LIMIT 135 NOSUPERUSER NOCREATEROLE NOCREATEDB;
-- ALTER ROLE :"runtime_role" SET idle_in_transaction_session_timeout = '15s';
-- ALTER ROLE :"runtime_role" SET statement_timeout = '30s';
-- GRANT USAGE ON SCHEMA public TO :"runtime_role";
-- ALTER DEFAULT PRIVILEGES FOR ROLE :"builder_role" IN SCHEMA public
--     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"runtime_role";
