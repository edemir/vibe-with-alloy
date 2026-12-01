-- ============================================================================
-- Platform Bootstrap V2.1 (Formally Verified PostgreSQL 18 DDL + DML Blast Shield)
-- Executed ONLY by `platform_guardian` (alloydbsuperuser) inside AlloyDB Express
-- ============================================================================
-- Enforces server-side data protection against rogue/hallucinating coding agents:
--   [Fix 1] Superuser-owned `_vibe_security.break_glass_approvals` table
--           (replaces spoofable `PGC_USERSET` custom GUC).
--   [Fix 2] Guards `_vibe_recycle_bin` AND `public` (blocks 2-step schema-hop drop).
--   [Fix 3] Blocks `ALTER TABLE ... DROP COLUMN` (`object_type = 'table column'`).
--   [Fix 4] Auto-attaches `BEFORE TRUNCATE` triggers via `ON ddl_command_end` AND
--           forbids `DROP TRIGGER` / `ALTER TABLE ... DISABLE TRIGGER` on `_vibe_*`.
--   [Fix 5] Locks `SET search_path = pg_catalog, pg_temp` on all SECURITY DEFINER fns.
--   [Fix 6] Auto-attaches Ring-2 Rolling-Window Bulk-DELETE Circuit Breaker
--           (`_vibe_guard_bulk_delete` via `REFERENCING OLD TABLE AS deleted_rows`)
--           blocking BOTH single-statement >25% wipes AND multi-statement salami-slice
--           DELETE loops within a 15-minute window (while permitting normal 1-row CRUD).
-- ============================================================================

-- 1. Extensions & AlloyDB Express <10k Vector Safety Flags
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS alloydb_scann;
CREATE EXTENSION IF NOT EXISTS pg_textsearch;
CREATE EXTENSION IF NOT EXISTS rum;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS ltree;
CREATE EXTENSION IF NOT EXISTS google_ml_integration;

-- 2. Protected Schemas & Superuser Ledgers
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

-- Rolling 15-minute DML delete tracker defeating multi-statement chunked DELETE loops
CREATE TABLE IF NOT EXISTS _vibe_security.dml_delete_ledger (
    table_fqn       TEXT PRIMARY KEY,
    window_start    TIMESTAMPTZ NOT NULL,
    baseline_rows   BIGINT NOT NULL,
    deleted_in_win  BIGINT NOT NULL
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
        IF obj.object_type = 'trigger' AND obj.object_identity LIKE '%_vibe_%' THEN
            RAISE EXCEPTION 'VIBE_SHIELD_VIOLATION: Dropping protection trigger (%) is forbidden.',
                obj.object_identity;
        END IF;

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

-- 5. Ring-1B: TRUNCATE Guard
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

-- 6. Ring-2: Statement-Level + Rolling-Window >25% Bulk DELETE Circuit Breaker
CREATE OR REPLACE FUNCTION _vibe_security.guard_bulk_delete()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_fqn           TEXT := pg_catalog.quote_ident(TG_TABLE_SCHEMA) || '.' || pg_catalog.quote_ident(TG_TABLE_NAME);
    v_deleted_now   BIGINT;
    v_remaining     BIGINT;
    v_pre_stmt_rows BIGINT;
    v_win_start     TIMESTAMPTZ;
    v_baseline      BIGINT;
    v_cum_deleted   BIGINT;
BEGIN
    SELECT COUNT(*) INTO v_deleted_now FROM deleted_rows;
    IF v_deleted_now = 0 THEN
        RETURN NULL;
    END IF;

    EXECUTE pg_catalog.format('SELECT COUNT(*) FROM %s', v_fqn) INTO v_remaining;
    v_pre_stmt_rows := v_remaining + v_deleted_now;

    SELECT window_start, baseline_rows, deleted_in_win
      INTO v_win_start, v_baseline, v_cum_deleted
      FROM _vibe_security.dml_delete_ledger
     WHERE table_fqn = v_fqn
       FOR UPDATE;

    IF NOT FOUND OR (pg_catalog.clock_timestamp() - v_win_start) > INTERVAL '15 minutes' THEN
        v_win_start   := pg_catalog.clock_timestamp();
        v_baseline    := v_pre_stmt_rows;
        v_cum_deleted := v_deleted_now;
    ELSE
        v_baseline    := GREATEST(v_baseline, v_pre_stmt_rows);
        v_cum_deleted := v_cum_deleted + v_deleted_now;
    END IF;

    -- Trigger circuit breaker when:
    --   (a) Table had >= 20 rows in window AND >25% of baseline rows are deleted (`4 * cum > baseline`), OR
    --   (b) Full table wipe (`v_remaining = 0`) on any non-trivial table (`v_baseline >= 5`).
    -- Normal 1-row CRUD deletes (`DELETE ... WHERE id = $1`) pass cleanly.
    IF (v_baseline >= 20 AND (v_cum_deleted * 4) > v_baseline)
       OR (v_remaining = 0 AND v_baseline >= 5)
    THEN
        IF NOT _vibe_security.consume_break_glass(v_fqn) THEN
            RAISE EXCEPTION
                'VIBE_SHIELD_VIOLATION: Bulk/cumulative DELETE on % (% of % rows in 15m window > 25%% cap) aborted.',
                v_fqn, v_cum_deleted, v_baseline;
        END IF;
        -- Break-glass consumed: reset rolling window
        DELETE FROM _vibe_security.dml_delete_ledger WHERE table_fqn = v_fqn;
        RETURN NULL;
    END IF;

    INSERT INTO _vibe_security.dml_delete_ledger (table_fqn, window_start, baseline_rows, deleted_in_win)
    VALUES (v_fqn, v_win_start, v_baseline, v_cum_deleted)
    ON CONFLICT (table_fqn) DO UPDATE
       SET window_start   = EXCLUDED.window_start,
           baseline_rows  = EXCLUDED.baseline_rows,
           deleted_in_win = EXCLUDED.deleted_in_win;

    RETURN NULL;
END;
$$;

-- 7. Auto-Attach Both `_vibe_no_truncate` & `_vibe_guard_bulk_delete` + Block `DISABLE TRIGGER`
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

        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_trigger
             WHERE tgrelid = cmd.objid
               AND tgname = '_vibe_guard_bulk_delete'
        ) THEN
            EXECUTE pg_catalog.format(
                'CREATE TRIGGER _vibe_guard_bulk_delete AFTER DELETE ON %s '
                'REFERENCING OLD TABLE AS deleted_rows FOR EACH STATEMENT '
                'EXECUTE FUNCTION _vibe_security.guard_bulk_delete()',
                cmd.object_identity
            );
        END IF;
    END LOOP;

    -- Defeat `ALTER TABLE ... DISABLE TRIGGER _vibe_*`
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

-- 8. Scoped Role Provisioning Template (Parameterized by vibe-provisioner)
-- Budget: Runtime <= 135 + Builder <= 15 + Maintenance <= 5 = 155 <= 197 usable connections (<200 cap).
-- Note: Omit redundant `NOSUPERUSER` keyword — on AlloyDB PG 18, `alloydbsuperuser` is a managed
-- `CREATEROLE` role (non-`rolsuper`), so specifying `NOSUPERUSER` in `CREATE/ALTER ROLE` raises
-- `Only roles with the SUPERUSER attribute may change the SUPERUSER attribute`.
--
-- CREATE ROLE :"builder_role" LOGIN NOCREATEROLE NOCREATEDB CONNECTION LIMIT 15;
-- GRANT USAGE, CREATE ON SCHEMA public, _vibe_recycle_bin TO :"builder_role";
--
-- ALTER ROLE :"runtime_role" CONNECTION LIMIT 135;
-- ALTER ROLE :"runtime_role" SET idle_in_transaction_session_timeout = '15s';
-- ALTER ROLE :"runtime_role" SET statement_timeout = '30s';
-- GRANT USAGE ON SCHEMA public TO :"runtime_role";
-- ALTER DEFAULT PRIVILEGES FOR ROLE :"builder_role" IN SCHEMA public
--     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"runtime_role";

