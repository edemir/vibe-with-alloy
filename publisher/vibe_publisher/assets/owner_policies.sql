-- Owner convention, applied by vibe-publisher after new migrations (as vibe_app_owner, inside
-- the same tenant transaction window). Builders only add an `owner_email text` column; this
-- turns every such table into a private-per-user table, fail-closed:
--   * no policy yet  -> DEFAULT current user, owner index, owner-only policy
--   * policy present -> left exactly as the migration wrote it ("custom")
--   * always         -> ENABLE + FORCE row level security
--   * NULLIF(..., '') ensures an empty or missing GUC evaluates to NULL, never matching `'' = ''`
-- Tables without `owner_email` are shared by every signed-in user of the app (reported in the
-- dry run so the builder's agent confirms that with the user).
DO $vibe_owner$
DECLARE
    t record;
BEGIN
    FOR t IN
        SELECT c.relname,
               a.atthasdef,
               EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) AS has_policy
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'owner_email' AND NOT a.attisdropped
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    LOOP
        IF NOT t.has_policy THEN
            IF NOT t.atthasdef THEN
                EXECUTE format(
                    'ALTER TABLE public.%I ALTER COLUMN owner_email SET DEFAULT NULLIF(current_setting(%L, true), %L)',
                    t.relname, 'app.iap_user_email', '');
            END IF;
            EXECUTE format(
                'CREATE POLICY vibe_owner ON public.%I '
                'USING (owner_email = NULLIF(current_setting(%L, true), %L)) '
                'WITH CHECK (owner_email = NULLIF(current_setting(%L, true), %L))',
                t.relname, 'app.iap_user_email', '', 'app.iap_user_email', '');
            EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON public.%I (owner_email)',
                           left(t.relname, 50) || '_owner_idx', t.relname);
        END IF;
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t.relname);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t.relname);
    END LOOP;
END
$vibe_owner$;
