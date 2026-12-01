#!/usr/bin/env python3
"""Generates a turnkey, org-specific Workgroup Config Skill (`<slug>-vibe-workgroup`).

Platform Admins run `terraform apply` once in `infra/terraform/`, export
`vibe-housing.json`, and run this generator to produce a self-contained skill
directory (`SKILL.md` + `references/vibe-housing.json`) that can be distributed
to every employee's Antigravity workspace/account — keeping the upstream
`vibe-with-alloy` repository 100% org-neutral while giving non-technical
vibe-coders a zero-jargon "just describe your app and get a live company URL" UX.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")

REQUIRED_HOUSING_KEYS = (
    "project_id",
    "region",
    "state_bucket",
    "vpc_network",
    "vpc_subnet",
    "org_tag_namespace",
)


def build_workgroup_skill_files(
    *,
    housing_data: dict[str, str],
    workgroup_slug: str,
    company_domain: str,
    default_share: str = "creator_and_team_on_request",
) -> tuple[str, dict[str, str]]:
    """Returns `(skill_md_content, enriched_housing_dict)` for `<slug>-vibe-workgroup`."""
    slug = workgroup_slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise ValueError(f"Invalid workgroup_slug {workgroup_slug!r}: expected lowercase [a-z0-9-] (3-32 chars).")

    domain = company_domain.strip().lower().lstrip("@")
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"Invalid company_domain {company_domain!r}: expected DNS domain like 'example.com'.")

    missing = [k for k in REQUIRED_HOUSING_KEYS if not str(housing_data.get(k, "")).strip()]
    if missing:
        raise ValueError(f"vibe-housing.json is missing required keys: {', '.join(missing)}")

    enriched = dict(housing_data)
    enriched["workgroup_slug"] = slug
    enriched["company_domain"] = domain
    enriched["team_share_principal"] = f"domain:{domain}"
    enriched["default_share_policy"] = default_share

    skill_name = f"{slug}-vibe-workgroup"

    if default_share == "domain_always":
        share_rule = (
            f"Always pass `--share team` by default so coworkers at `@{domain}` can open published links "
            f"(unless the user explicitly asks to keep the app private to themselves, in which case pass `--share creator`)."
        )
    elif default_share == "creator_only":
        share_rule = (
            "Always pass `--share creator` so only the signed-in creator can access the published link."
        )
    else:
        share_rule = (
            f"Pass `--share creator` for personal drafts, and automatically pass `--share team` (granting `@{domain}` "
            f"coworkers access) whenever the user says *'for my team'*, *'for coworkers'*, *'share with the team'*, or *'internal team tool'*."
        )

    skill_md = f"""---
name: {skill_name}
description: "Workgroup environment & zero-jargon publishing profile for {domain} internal web apps, team tools, trackers, portals, approval boards, dashboards, and AI/media workspaces. Use automatically whenever the user wants to build, save data for, host, publish, or share a stateful web app or internal tool (even when they mention zero cloud, login, or database terms). Supplies the pre-configured {domain} housing environment (`references/vibe-housing.json`), company login sharing defaults, and strict plain-English UX rules alongside `vibe-express-shared` and `alloydb-ai-data`. Don't use for stateless client-only calculators/widgets with no saved data, local CLI scripts, or tasks explicitly targeting an unrelated external cloud/database."
---

# `{skill_name}` — Invisible Infrastructure Profile (`@{domain}`)

This skill binds the pre-provisioned **`@{domain}`** company app environment (`references/vibe-housing.json`) so non-technical builders can describe an app in plain English and get a live, company-login-protected URL without ever touching cloud configuration.

---

## 1. Mandatory Skill Composition (Run First)

1. **Always Compose With Platform & Data Skills:**
   - Call `lookup_skills` on `["vibe-express-shared"]` immediately (and include `"alloydb-ai-data"` in the same call whenever the app involves search, AI categorization/ranking/summaries, plain-English Q&A over data, uploaded images/documents/videos, forecasting, or hierarchies).
   - Call `get_skill_resources` on `{skill_name}` for `["references/vibe-housing.json"]` and write its JSON contents to `/tmp/vibe_kit/vibe-housing.json`.

---

## 2. Strict Zero-Jargon UX Contract ("Invisible Infrastructure")

1. **Speak 100% in Plain Product Language:**
   - Unless the user explicitly asks about technical internals, **NEVER** mention `gcloud`, `ADC`, `AlloyDB`, `PostgreSQL`, `PgBouncer`, `PSC`, `IAP`, `Cloud Run`, `Cloud Build`, `VPC`, `Service Accounts`, `Terraform`, or CLI flags.
   - Frame platform behaviors naturally: *"company Google sign-in"*, *"saved team workspace"*, *"private file storage"*, and *"waking up after inactivity"*.
2. **Zero Infrastructure Questions:**
   - **NEVER** ask the user for a GCP project ID, region, bucket, network, or their email address. Everything is pre-configured in `references/vibe-housing.json`, and their `@{domain}` identity is detected automatically when they sign in.
3. **Sharing Defaults (`@{domain}`):**
   - {share_rule}

---

## 3. End-to-End Build & Live Publish Workflow

1. **Build the App Cleanly in the Workspace:**
   - Scaffold a clean, modern full-stack app (e.g., Python FastAPI or Node/Express + polished responsive UI) with a `Dockerfile` listening on `$PORT` (`8080`).
   - Implement `GET /_vibe/alive` returning `200 OK` (`{{"ok": true}}`) purely from memory with **zero** database queries or background timers.
   - Connect to `$DATABASE_URL` (`connect_timeout=35`, `min_size=0`), read the signed-in user from `X-Goog-Authenticated-User-Email` (strip `accounts.google.com:`), and set `SELECT set_config('app.iap_user_email', $1, true)` inside transactions for Row-Level Security.
   - Store any uploaded photos, PDFs, or media (`> 64 KB`) in `$VIBE_STATE_FOLDER/assets/` (saving only `gcs_uri TEXT` and metadata in SQL — never `BYTEA` or base64 data URIs) and serve them through an authenticated app route.
   - Place schema DDL in `migrations/001_init.sql` (never emit `DROP TABLE`, `DROP COLUMN`, or `TRUNCATE`).
2. **Fetch Self-Contained Publisher Kit:**
   - Call `get_skill_resources` on `vibe-express-shared` for:
     `["assets/service.tmpl.yaml", "assets/platform_bootstrap_v2.sql", "scripts/ensure_gcloud.sh", "scripts/vibe_workspace_spec.py", "scripts/vibe_lint.py", "scripts/vibe_publish.py"]`
   - Save them under `/tmp/vibe_kit/assets/` and `/tmp/vibe_kit/scripts/` (preserving `assets/` and `scripts/` subdirectories, `chmod +x` on scripts).
3. **Silent Tool Bootstrap & Friendly Work Sign-In:**
   - Run `bash /tmp/vibe_kit/scripts/ensure_gcloud.sh` silently.
   - Check if the user is already signed in (`$HOME/.local/bin/gcloud auth print-access-token`).
   - If not signed in yet, run `export PATH="$HOME/.local/bin:$PATH" && gcloud auth login --no-launch-browser --update-adc` (`WaitMsBeforeAsync: 4000`). Present **only** the Google sign-in link in friendly plain English:
     > *"To publish your app behind `@{domain}` sign-in, open this [Google sign-in link](<URL>), sign in with your `@{domain}` account, and paste the verification code here."*
   - When the user replies with the code, pass it to the waiting login task via `manage_task` (`Action="send_input"`, `Input="<code>\\n"`).
4. **Publish & Bookmark Live URL:**
   - Run:
     ```bash
     python3 /tmp/vibe_kit/scripts/vibe_publish.py \\
       --housing-config /tmp/vibe_kit/vibe-housing.json \\
       --app <app-slug> \\
       --app-dir <app-dir> \\
       --share <creator|team>
     ```
   - Create a `UserFacing: true` `.url.json` artifact for the returned `url` and present the live link!
"""
    return skill_md, enriched


def generate_workgroup_skill_dir(
    *,
    housing_config_path: Path,
    workgroup_slug: str,
    company_domain: str,
    out_dir: Path,
    default_share: str = "creator_and_team_on_request",
) -> Path:
    raw = json.loads(housing_config_path.read_text(encoding="utf-8"))
    skill_md, enriched = build_workgroup_skill_files(
        housing_data=raw,
        workgroup_slug=workgroup_slug,
        company_domain=company_domain,
        default_share=default_share,
    )
    refs_dir = out_dir / "references"
    refs_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")
    (refs_dir / "vibe-housing.json").write_text(json.dumps(enriched, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate an org-specific `<slug>-vibe-workgroup` skill directory.")
    parser.add_argument("--housing-config", type=Path, required=True, help="Path to Terraform-exported vibe-housing.json.")
    parser.add_argument("--workgroup-slug", required=True, help="Short lowercase org/workgroup slug (e.g. 'acme').")
    parser.add_argument("--company-domain", required=True, help="Workspace/IdP email domain (e.g. 'acme.example.com').")
    parser.add_argument(
        "--default-share",
        choices=("creator_and_team_on_request", "creator_only", "domain_always"),
        default="creator_and_team_on_request",
        help="Default company sharing rule.",
    )
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for the generated skill.")
    args = parser.parse_args()

    out = generate_workgroup_skill_dir(
        housing_config_path=args.housing_config,
        workgroup_slug=args.workgroup_slug,
        company_domain=args.company_domain,
        out_dir=args.out_dir,
        default_share=args.default_share,
    )
    print(json.dumps({"ok": True, "skill_dir": str(out.resolve()), "skill_name": f"{args.workgroup_slug.strip().lower()}-vibe-workgroup"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
