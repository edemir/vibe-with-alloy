---
name: <org>-vibe-workgroup
description: "Workgroup environment & zero-jargon publishing profile for <company_domain> internal web apps, team tools, trackers, portals, approval boards, dashboards, and AI/media workspaces. Use automatically whenever the user wants to build, save data for, host, publish, or share a stateful web app or internal tool (even when they mention zero cloud, login, or database terms). Supplies the pre-configured <company_domain> housing environment (`references/vibe-housing.json`), company login sharing defaults, and plain-English UX rules alongside `vibe-express-shared` and `alloydb-ai-data`. Don't use for stateless client-only calculators/widgets with no saved data, local CLI scripts, or tasks explicitly targeting an unrelated external cloud/database."
---

# `<org>-vibe-workgroup` — Invisible Infrastructure Profile (`@<company_domain>`)

Supplies the pre-provisioned **`@<company_domain>`** company app environment (`references/vibe-housing.json`) so builders can describe an internal tool in plain English and get a live, company-login-protected URL without touching cloud configuration.

---

## 1. Skill Composition

1. Activate **`vibe-express-shared`** (and read its `references/gcp_playbook.md` before running cloud provisioning or deployment commands).
2. Activate **`alloydb-ai-data`** whenever the app involves semantic/hybrid search, AI categorization/ranking/summaries, plain-English Q&A over data, uploaded images/documents/videos, forecasting, or hierarchies.
3. Read `references/vibe-housing.json` for `project_id`, `region`, `state_bucket`, `vpc_network`, `vpc_subnet`, and `team_share_principal` (`domain:<company_domain>`), deferring general CLI/auth/service syntax to [`google/skills`](https://github.com/google/skills) (`gcloud`, `google-cloud-recipe-auth`, `alloydb-basics`, `cloud-run-basics`, `cloud-build-basics`, `google-cloud-storage-basics`) when available.

---

## 2. Plain-Language UX ("Invisible Infrastructure")

1. **Why Jargon Stays Hidden:** Coworkers using this skill are often PMs, designers, or operations leads who want a working internal tool, not a cloud tutorial. Keep `gcloud`, `ADC`, `AlloyDB`, `PostgreSQL`, `PSC`, `IAP`, `Cloud Run`, `Cloud Build`, `VPC`, and Service Account details behind the scenes unless the user asks how the stack works, and keep their project directory clean with only app code, `Dockerfile`, `migrations/`, and `service.yaml`.
2. **Silent Setup & Friendly Sign-In:** Resolve project, region, bucket, and network directly from `references/vibe-housing.json` without asking the user. If they aren't signed in yet, share only the clickable Google sign-in link in plain language (*"Sign in with your `@<company_domain>` Google account so I can publish your app, then paste the verification code here"*).
3. **Sharing Policy (`@<company_domain>`):**
   - Grant `user:<creator>` for private drafts, and also grant `domain:<company_domain>` (or the configured `team_share_principal`) whenever the user asks to build or share a tool *for their team or coworkers*.

---

## 3. Adaptive Build & Publish Flow

1. **App & Schema:** Build a responsive full-stack app listening on `$PORT` (`8080`) with in-memory `GET /_vibe/alive` (zero SQL, zero background timers), a bounded single-process DB pool (`min_size=0, max_size=10`, `connect_timeout=35`), `X-Goog-Authenticated-User-Email` → `set_config('app.iap_user_email', $1, true)` RLS, external objects (`> 64 KB`) in `$VIBE_STATE_FOLDER/assets/`, and non-destructive SQL in `migrations/`.
2. **Self-Audit & Roll Out:** Follow `vibe-express-shared` (`SKILL.md` pre-deploy checklist + `references/gcp_playbook.md`) — provisioning the slice on first deploy, running VPC SQL migrations only when `migrations/` changes (skipping DB jobs on UI-only edits for ~15s rollouts), deploying the `@sha256`-pinned 2-container Cloud Run service, binding access per Section 2.3, and returning the live URL.
