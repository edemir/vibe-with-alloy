---
name: <org>-vibe-workgroup
description: "Workgroup defaults for building <company_domain> internal web apps, team tools, trackers, portals, approval boards, dashboards, and AI/media workspaces: local-first development (PGlite database, local files, local user) and, only when asked, publishing for coworkers behind company sign-in via the <org> vibe-publisher. Use automatically whenever the user builds, prototypes, or iterates on an app that saves data, and when they ask to deploy, publish, host, or share it (even when they mention no cloud, login, or database terms). Supplies `references/vibe-housing.json` and plain-English UX rules alongside `vibe-publish` and `alloydb-ai-data`. Don't use for stateless client-only widgets with no saved data, local CLI scripts, or tasks targeting an unrelated external cloud/database."
---

# `<org>-vibe-workgroup`: Local-First Building, One-Step Publishing (`@<company_domain>`)

Builders describe a tool in plain English and get a working local app right away. When they say "share it with my team", they get a live, company-login-protected URL. They never touch cloud configuration.

---

## 1. While Building (default): stay local

1. **Database: PGlite** (`@electric-sql/pglite`, data in `./data/pgdata`; for Python, a local Postgres or SQLite behind the same seam). It's real PostgreSQL, so the schema and queries carry over to the team database unchanged. If a project already uses SQLite or JSON files, keep them; `vibe-publish` ports them later.
2. **Write schema as SQL files from day one:** `migrations/0001_init.sql`, `0002_...`. Apply them to PGlite at startup *in local mode only*. Include `owner_email` + RLS policies on per-user tables (`vibe-publish/references/porting.md`), so local behaviour matches production.
3. **Three seams** (keep them thin; see `vibe-publish/references/runtime_contract.md`):
   - `db`: PGlite locally, the pooled `DATABASE_URL` when `VIBE_MODE=cloud`. Every request runs in a transaction that sets `app.iap_user_email`.
   - `currentUser()`: `VIBE_LOCAL_USER` (or `me@localhost`) locally, the verified company sign-in identity in the cloud.
   - `saveFile` / `getFile`: `./data/uploads` locally, the app's private storage folder in the cloud. Never store file bytes in the database.
4. **Habits that make publishing painless:** a `/_vibe/alive` endpoint that never queries the DB; no timers or cron jobs that query the DB; retire tables or columns instead of dropping them; add `data/` and `.env*` to `.gitignore`.
5. **Don't** activate `vibe-publish`, ask about projects or regions, or create cloud resources during building.

## 2. When the User Asks to Publish or Share: activate `vibe-publish`

- Read `references/vibe-housing.json`: `publisher_url`, `allowed_email_domains`, `team_share_principal`, `default_share_policy`. Never ask the user for these.
- Activate **`alloydb-ai-data`** for semantic/hybrid search, AI categorization/ranking/summaries, plain-English Q&A over data, media, forecasting, or hierarchies.

## 3. Plain-Language UX ("Invisible Infrastructure")

1. Coworkers are often PMs, designers, or ops leads. Say "your app", "your team database", "company sign-in", "publish". Keep `gcloud`, AlloyDB, PostgreSQL, IAP, Cloud Run, Cloud Build, and service accounts out of the conversation unless asked.
2. **Sign-in:** if publishing needs a sign-in, give one plain instruction: *"Sign in with your `@<company_domain>` Google account (`gcloud auth login`) so I can publish your app."*
3. **Sharing policy (`default_share_policy`):**
   - `creator_only`: publish privately, and share only when asked.
   - `creator_and_team_on_request` (default): private first, and add `team_share_principal` when the user says the tool is *for their team*.
   - `domain_always`: always include `team_share_principal`.
   - Individual coworkers: `user:<name>@<allowed domain>`.
