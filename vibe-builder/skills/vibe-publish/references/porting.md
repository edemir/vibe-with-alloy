# Porting Local State to the Team Database (PostgreSQL 18)

Port the *schema* to `migrations/0001_init.sql`. Move *data* only when the user opts in (`seed/<table>.jsonl` + `"import": "seed"`). Keep local mode working: the app reads `VIBE_MODE` and uses PGlite/SQLite/files locally and the team database in cloud mode.

## Where each kind of local state goes

| Local state | Team destination | Notes |
|---|---|---|
| PGlite | Same SQL, unchanged | Already PostgreSQL. Export DDL with `pg_dump --schema-only` semantics, or copy your `CREATE TABLE`s. |
| SQLite tables | PostgreSQL tables | Use the type map below, then add `owner_email` + RLS. |
| JSONL / JSON files of records | One table per file: `id`, `owner_email`, `doc jsonb`, plus generated columns for fields you filter or sort on | Keep the document shape. Promote hot fields later via a new migration. |
| Settings / config JSON | `app_settings(key text primary key, value jsonb)` | Per-user? Add `owner_email` to the key. |
| `./uploads`, `./data/uploads`, generated images/PDFs | Private files under `$VIBE_STATE_FOLDER/assets/` + a row with `gcs_uri text` | Never store bytes in the DB (`BYTEA`/base64 are rejected). Upload after publish through the app itself. |
| Browser `localStorage` / `IndexedDB` | Server tables behind an API | Data on each person's browser can't be shared. Move it server-side and keep a local cache only if needed. |
| In-memory arrays / mock data | Table + optional `seed/` | Prefer schema-only. Seed only reference data (categories, statuses). |

## SQLite → PostgreSQL type map

| SQLite | PostgreSQL |
|---|---|
| `INTEGER PRIMARY KEY [AUTOINCREMENT]` | `bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` |
| `INTEGER` used as boolean (0/1) | `boolean` (convert values in seed rows to `true`/`false`) |
| `INTEGER` / `REAL` | `bigint` / `double precision` (money → `numeric(12,2)`) |
| `TEXT` holding ISO dates or epoch ints | `timestamptz` (seed values as ISO-8601 strings) |
| `TEXT` holding JSON | `jsonb` |
| `TEXT` / untyped | `text` |
| `BLOB` | **Not allowed**: move the bytes to GCS, keep `gcs_uri text` |
| `datetime('now')`, `CURRENT_TIMESTAMP` | `now()` |
| `INSERT OR REPLACE` / `ON CONFLICT REPLACE` | `INSERT ... ON CONFLICT (...) DO UPDATE` |
| `?` placeholders | `$1, $2, ...` (or your driver's style) |
| `LIKE` (case-insensitive in SQLite) | `ILIKE` |

## The ownership pattern (every table holding per-user data)

```sql
-- migrations/0001_init.sql
CREATE TABLE public.tasks (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_email text NOT NULL DEFAULT current_setting('app.iap_user_email', true),
    title       text NOT NULL,
    done        boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tasks FORCE ROW LEVEL SECURITY;
CREATE POLICY tasks_owner ON public.tasks
    USING (owner_email = current_setting('app.iap_user_email', true))
    WITH CHECK (owner_email = current_setting('app.iap_user_email', true));
CREATE INDEX tasks_owner_idx ON public.tasks (owner_email);
```

For **team-shared** tables (everyone sees all rows, but only authors edit their own), use `USING (true)` for `SELECT`, and owner checks for `UPDATE`/`DELETE`/`INSERT`:

```sql
CREATE POLICY board_read  ON public.board FOR SELECT USING (true);
CREATE POLICY board_write ON public.board FOR ALL
    USING (owner_email = current_setting('app.iap_user_email', true))
    WITH CHECK (owner_email = current_setting('app.iap_user_email', true));
```

## JSONL document tables

```sql
CREATE TABLE public.notes (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_email text NOT NULL DEFAULT current_setting('app.iap_user_email', true),
    doc         jsonb NOT NULL,
    title       text GENERATED ALWAYS AS (doc->>'title') STORED,
    due_on      date GENERATED ALWAYS AS ((doc->>'due_on')::date) STORED
);
-- + ENABLE/FORCE RLS and the owner policy as above
```
Seed line: `{"doc": {"title": "Kickoff", "due_on": "2026-12-10", "tags": ["q1"]}}`. Don't include generated columns in seed rows.

## Seed files (`seed/<table>.jsonl`, only with `"import": "seed"`)

- One JSON object per line. Keys must be existing column names (`^[a-z_][a-z0-9_]*$`). Missing keys take column defaults.
- Rows are inserted **as the publishing user with RLS on**: omit `owner_email` (the default fills it) and identity columns.
- Each table imports **once**. Later publishes skip it, so an accidental re-publish never duplicates rows.
- Warn the user before seeding personal or customer data. Default to schema-only.
- The table must already exist in a migration, or the publish fails with a clear error.

## Migrations from ORMs

Generate SQL files, never run migrations from the app at startup (the runtime login can't run DDL):
- Prisma: `prisma migrate diff --from-empty --to-schema-datamodel prisma/schema.prisma --script > migrations/0001_init.sql`
- Drizzle: `drizzle-kit generate`, then copy the SQL into `migrations/NNNN_*.sql`
- SQLAlchemy/Alembic: `alembic upgrade head --sql > migrations/0001_init.sql` (remove `BEGIN`/`COMMIT`)

Then add the RLS statements above.

## Retiring things (the database blocks destructive DDL)

- Retire a table: `ALTER TABLE public.old SET SCHEMA _vibe_recycle_bin;`
- Retire a column: `ALTER TABLE public.t RENAME COLUMN c TO _deprecated_c;`
