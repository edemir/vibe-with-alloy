#!/usr/bin/env python3
"""Bundled CLI helper for `vibe-express-shared` to derive canonical V2 workspace
identifiers (`vibe--<owner_slug>--<app_slug>`) for ANY target GCP Housing Project
and optionally render `service.yaml` in a single trajectory step.

Housing Project Resolution Order:
  1. Explicit CLI flags (`--project-id`, `--state-bucket`, `--region`, `--vpc-network`, `--vpc-subnet`)
  2. Housing manifest JSON (`--housing-config` or `./vibe-housing.json` from `terraform output`)
  3. Environment variables (`$VIBE_PROJECT_ID`, `$GOOGLE_CLOUD_PROJECT`, `$VIBE_STATE_BUCKET`, `$VIBE_REGION`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import string
from typing import Any
import urllib.parse

PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def _load_housing_json(config_path: Path | None) -> dict[str, Any]:
    candidates: list[Path] = []
    if config_path:
        candidates.append(config_path)
    env_cfg = os.environ.get("VIBE_HOUSING_CONFIG")
    if env_cfg:
        candidates.append(Path(env_cfg))
    candidates.append(Path.cwd() / "vibe-housing.json")
    skills_root = Path(__file__).resolve().parent.parent.parent
    if skills_root.is_dir():
        candidates.extend(sorted(skills_root.glob("*/references/vibe-housing.json")))
    candidates.extend(sorted(Path.home().glob(".*/skills/*/references/vibe-housing.json")))
    for p in candidates:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    return {}


def compute_spec(
    email: str,
    app_name: str,
    project_id: str | None = None,
    region: str | None = None,
    state_bucket: str | None = None,
    vpc_network: str | None = None,
    vpc_subnet: str | None = None,
    housing_config: Path | None = None,
) -> dict[str, str]:
    raw_cfg = _load_housing_json(housing_config)
    cfg = (
        raw_cfg
        if (not project_id or raw_cfg.get("project_id") == project_id.strip().lower())
        else {}
    )
    resolved_project = (
        project_id
        or cfg.get("project_id")
        or os.environ.get("VIBE_PROJECT_ID")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
        or "prj-vibe-factory"
    ).strip().lower()

    if not PROJECT_ID_RE.match(resolved_project):
        raise ValueError(f"Invalid GCP Housing project_id: {resolved_project!r}")

    resolved_region = (
        region or cfg.get("region") or os.environ.get("VIBE_REGION") or "us-west1"
    ).strip()

    resolved_bucket = (
        state_bucket
        or cfg.get("state_bucket")
        or os.environ.get("VIBE_STATE_BUCKET")
        or ("vibe-factory-state" if resolved_project == "prj-vibe-factory" else f"{resolved_project}-vibe-state")
    ).strip()

    resolved_vpc = (vpc_network or cfg.get("vpc_network") or "vibe-shared-vpc").strip()
    cfg_subnet = cfg.get("vpc_subnet") if (not region or cfg.get("region") == resolved_region) else None
    resolved_subnet = (vpc_subnet or cfg_subnet or f"vibe-egress-{resolved_region}").strip()

    clean_email = email.strip().lower()
    local_part = clean_email.split("@", 1)[0]
    alpha = re.sub(r"[^a-z0-9]", "", local_part)
    if not alpha or not alpha[0].isalpha():
        alpha = "u" + alpha
    owner_slug = f"{alpha[:12]}{hashlib.sha256(clean_email.encode()).hexdigest()[:4]}"
    app_slug = app_name.strip().lower()
    if "--" in app_slug or not re.match(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$", app_slug):
        raise ValueError(f"Invalid app_slug: {app_name!r}")

    resource_id = f"vibe--{owner_slug}--{app_slug}"
    pair_hash8 = hashlib.sha256(f"{owner_slug}:{app_slug}".encode()).hexdigest()[:8]
    runtime_sa_id = f"vrt-{owner_slug[:14]}-{pair_hash8}"
    runtime_sa_email = f"{runtime_sa_id}@{resolved_project}.iam.gserviceaccount.com"
    db_runtime_role = f"{runtime_sa_id}@{resolved_project}.iam"

    company_domain = str(cfg.get("company_domain", "")).strip()
    team_principal = str(
        cfg.get("team_share_principal") or (f"domain:{company_domain}" if company_domain else "")
    ).strip()

    return {
        "PROJECT_ID": resolved_project,
        "STATE_BUCKET": resolved_bucket,
        "VPC_NETWORK": resolved_vpc,
        "VPC_SUBNET": resolved_subnet,
        "RESOURCE_ID": resource_id,
        "OWNER_SLUG": owner_slug,
        "APP_SLUG": app_slug,
        "REGION": resolved_region,
        "RUNTIME_SA_EMAIL": runtime_sa_email,
        "DB_RUNTIME_ROLE": db_runtime_role,
        "DB_RUNTIME_ROLE_URLENC": urllib.parse.quote(db_runtime_role, safe=""),
        "VIBE_STATE_FOLDER": f"gs://{resolved_bucket}/tenants/{owner_slug}/{app_slug}/",
        "COMPANY_DOMAIN": company_domain,
        "TEAM_SHARE_PRINCIPAL": team_principal,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute canonical Vibe workspace spec for a Housing Project.")
    parser.add_argument("--email", required=True, help="Builder corporate email.")
    parser.add_argument("--app", required=True, help="App slug (e.g., equip-tracker).")
    parser.add_argument("--project-id", default=None, help="Target GCP Housing Project ID.")
    parser.add_argument("--region", default=None, help="GCP region (default: us-west1 or vibe-housing.json).")
    parser.add_argument("--state-bucket", default=None, help="Override GCS state bucket (<project_id>-vibe-state).")
    parser.add_argument("--vpc-network", default=None, help="Override VPC network name.")
    parser.add_argument("--vpc-subnet", default=None, help="Override Direct VPC Egress subnet name.")
    parser.add_argument("--housing-config", type=Path, default=None, help="Path to vibe-housing.json.")
    parser.add_argument("--image", default=None, help="Container image URI/digest.")
    parser.add_argument("--render-service-yaml", type=Path, default=None)
    args = parser.parse_args()

    spec = compute_spec(
        email=args.email,
        app_name=args.app,
        project_id=args.project_id,
        region=args.region,
        state_bucket=args.state_bucket,
        vpc_network=args.vpc_network,
        vpc_subnet=args.vpc_subnet,
        housing_config=args.housing_config,
    )
    spec["APP_IMAGE_DIGEST"] = (
        args.image
        or f"{spec['REGION']}-docker.pkg.dev/{spec['PROJECT_ID']}/vibe-apps/{spec['RESOURCE_ID']}:latest"
    )

    if args.render_service_yaml:
        tmpl_path = (
            Path(__file__).resolve().parent.parent.parent
            / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"
        )
        rendered = string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(spec)
        args.render_service_yaml.write_text(rendered, encoding="utf-8")

    print(json.dumps(spec, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
