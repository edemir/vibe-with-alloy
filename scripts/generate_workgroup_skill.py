#!/usr/bin/env python3
"""Generates a turnkey, org-specific Workgroup Config Skill (`<slug>-vibe-workgroup`).

Platform Admins run `terraform apply` once in `infra/terraform/`, export
`vibe-housing.json`, and run this generator to produce a self-contained Agent Skill
directory (`SKILL.md` + `references/vibe-housing.json`) that can be distributed
to every employee's coding agent — keeping the upstream `vibe-with-alloy`
repository 100% org-neutral while giving non-technical builders a zero-jargon
"just describe your app and get a live company URL" UX.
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
            f"Bind both `user:<creator>` and `domain:{domain}` by default so coworkers at `@{domain}` can open published links "
            f"(unless the user explicitly asks to keep the app private to themselves)."
        )
    elif default_share == "creator_only":
        share_rule = (
            "Bind only `user:<creator>` so only the signed-in creator can access the published link."
        )
    else:
        share_rule = (
            f"Bind `user:<creator>` for personal drafts, and also bind `domain:{domain}` (granting `@{domain}` "
            f"coworkers access) whenever the user says *'for my team'*, *'for coworkers'*, *'share with the team'*, or *'internal team tool'*."
        )

    skill_md = f"""---
name: {skill_name}
description: "Workgroup environment & zero-jargon publishing profile for {domain} internal web apps, team tools, trackers, portals, approval boards, dashboards, and AI/media workspaces. Use automatically whenever the user wants to build, save data for, host, publish, or share a stateful web app or internal tool (even when they mention zero cloud, login, or database terms). Supplies the pre-configured {domain} housing environment (`references/vibe-housing.json`), company login sharing defaults, and strict plain-English UX rules alongside `vibe-express-shared` and `alloydb-ai-data`. Don't use for stateless client-only calculators/widgets with no saved data, local CLI scripts, or tasks explicitly targeting an unrelated external cloud/database."
---

# `{skill_name}` — Invisible Infrastructure Profile (`@{domain}`)

This skill supplies the pre-provisioned **`@{domain}`** company app environment (`references/vibe-housing.json`) so non-technical builders can describe an app in plain English and get a live, company-login-protected URL without touching cloud configuration.

---

## 1. Skill Composition (Activate Immediately)

1. Activate **`vibe-express-shared`** (and read its `references/gcp_playbook.md` before running cloud provisioning or deployment commands).
2. Also activate **`alloydb-ai-data`** whenever the app involves semantic/hybrid search, AI categorization/ranking/summaries, plain-English Q&A over data, uploaded images/documents/videos, forecasting, or hierarchies.
3. Read this skill's `references/vibe-housing.json` (or let `vibe_workspace_spec.py` auto-discover it) for the target project, region, VPC, state bucket, and `domain:{domain}` sharing principal.

---

## 2. Zero-Jargon UX Contract ("Invisible Infrastructure")

1. **100% Plain Product Language:**
   - Unless the user explicitly asks about technical internals, **NEVER** mention `gcloud`, `ADC`, `AlloyDB`, `PostgreSQL`, `PgBouncer`, `PSC`, `IAP`, `Cloud Run`, `Cloud Build`, `VPC`, `Service Accounts`, `Terraform`, or CLI flags.
   - Never dump infrastructure shell scripts into the user's project workspace — keep the project directory clean with only the user's application code, `Dockerfile`, `migrations/`, and `service.yaml`.
2. **Zero Infrastructure Questions:**
   - **NEVER** ask for a GCP project ID, region, bucket, network, or email address. Ensure CLI readiness silently, and if the user is not signed in yet, show **only** the clickable Google sign-in link in plain English (*"Sign in with your `@{domain}` Google account so I can publish your app, then paste the verification code here"*).
3. **Sharing Policy (`@{domain}`):**
   - {share_rule}

---

## 3. Adaptive Build & Publish Flow

1. **App & Schema:** Build a polished full-stack app listening on `$PORT` (`8080`) with in-memory `GET /_vibe/alive` (zero SQL, zero background timers), `$DATABASE_URL` (`connect_timeout=35`, `min_size=0`), `X-Goog-Authenticated-User-Email` → `set_config('app.iap_user_email', $1, true)` RLS, external objects (`> 64 KB`) in `$VIBE_STATE_FOLDER/assets/` (never `BYTEA`), and non-destructive SQL in `migrations/`.
2. **Deterministic Spec & Lint Gate:** Derive canonical identifiers and starter `service.yaml` via `<path/to/vibe-express-shared>/scripts/vibe_workspace_spec.py`, customize `service.yaml` freely for the app's needs, and verify `vibe_lint.py --service-yaml service.yaml --src-dir .` exits `0`.
3. **Adaptive Provision, Migrate & Roll Out:** Follow `vibe-express-shared`'s `references/gcp_playbook.md` — provisioning the slice on first deploy, running VPC SQL migrations **only** when `migrations/` changes (skipping DB jobs on UI-only edits for ~15s rollouts), deploying the `@sha256`-pinned Cloud Run service, binding access per Section 2.3, and returning the live URL.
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
