#!/usr/bin/env python3
"""Bundled CLI helper for `vibe-express-shared` to derive canonical V2 workspace
identifiers (`vibe--<owner_slug>--<app_slug>`) and optionally render `service.yaml`
in a single trajectory step without repo exploration.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import string
import urllib.parse

SHARED_PROJECT_ID = "prj-vibe-factory"


def compute_spec(email: str, app_name: str, region: str = "us-west1") -> dict[str, str]:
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
    runtime_sa_email = f"{runtime_sa_id}@{SHARED_PROJECT_ID}.iam.gserviceaccount.com"
    db_runtime_role = f"{runtime_sa_id}@{SHARED_PROJECT_ID}.iam"

    return {
        "RESOURCE_ID": resource_id,
        "OWNER_SLUG": owner_slug,
        "APP_SLUG": app_slug,
        "REGION": region,
        "RUNTIME_SA_EMAIL": runtime_sa_email,
        "DB_RUNTIME_ROLE": db_runtime_role,
        "DB_RUNTIME_ROLE_URLENC": urllib.parse.quote(db_runtime_role, safe=""),
        "VIBE_STATE_FOLDER": f"gs://vibe-factory-state/tenants/{owner_slug}/{app_slug}/",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute canonical Vibe Factory workspace spec.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--app", required=True)
    parser.add_argument("--region", default="us-west1")
    parser.add_argument("--image", default="us-west1-docker.pkg.dev/prj-vibe-factory/apps/app:latest")
    parser.add_argument("--render-service-yaml", type=Path, default=None)
    args = parser.parse_args()

    spec = compute_spec(args.email, args.app, args.region)
    spec["APP_IMAGE_DIGEST"] = args.image

    if args.render_service_yaml:
        tmpl_path = Path(__file__).resolve().parent.parent / "assets" / "service.tmpl.yaml"
        rendered = string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(spec)
        args.render_service_yaml.write_text(rendered, encoding="utf-8")

    print(json.dumps(spec, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
