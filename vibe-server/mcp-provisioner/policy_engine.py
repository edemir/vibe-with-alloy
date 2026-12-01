"""Brokered IAM, Naming, and Network Policy Engine for Any Vibe Housing Project.

Enforces the formally verified V2 invariants inside a parameterized GCP Housing
Project (`project_id`, configured via `vibe-housing.json` or environment/CLI inputs):
  1. Prefix-collision-free canonical identifiers (`vibe--<owner_slug>--<app_slug>`).
  2. Dual-key ABAC CEL conditions (canonical resource name + immutable GCP Tag).
  3. Resource-level `actAs` binding (zero project-wide SA impersonation).
  4. Per-cluster AlloyDB `alloydb.client` scoping + GCS Managed Folder scoping.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

# Fallback constants used ONLY when neither explicit args, `vibe-housing.json`,
# nor `VIBE_PROJECT_ID` / `GOOGLE_CLOUD_PROJECT` are supplied.
SHARED_PROJECT_ID = os.environ.get("VIBE_PROJECT_ID") or os.environ.get("GOOGLE_CLOUD_PROJECT") or "prj-vibe-factory"
ORG_TAG_NAMESPACE = os.environ.get("VIBE_ORG_TAG_NAMESPACE") or "acme-org"
DEFAULT_WORKFORCE_POOL = os.environ.get("VIBE_WORKFORCE_POOL") or "acme-workforce"

PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
OWNER_ALNUM_RE = re.compile(r"^[a-z][a-z0-9]{2,19}$")
APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$")


def resolve_default_state_bucket(project_id: str, explicit_bucket: str | None = None) -> str:
    """Resolves the HNS GCS bucket name for a given Housing Project.

    Matches `infra/terraform/main.tf` (`<project_id>-vibe-state`), while preserving
    `vibe-factory-state` for legacy `prj-vibe-factory` compatibility if unconfigured.
    """
    if explicit_bucket:
        return explicit_bucket.strip()
    env_bucket = os.environ.get("VIBE_STATE_BUCKET", "").strip()
    if env_bucket:
        return env_bucket
    if project_id == "prj-vibe-factory":
        return "vibe-factory-state"
    return f"{project_id}-vibe-state"


def load_housing_config(config_path: Path | None = None) -> dict[str, Any]:
    """Loads `vibe-housing.json` emitted by `terraform output -raw housing_config_json`."""
    candidates: list[Path] = []
    if config_path:
        candidates.append(config_path)
    env_cfg = os.environ.get("VIBE_HOUSING_CONFIG")
    if env_cfg:
        candidates.append(Path(env_cfg))
    candidates.extend([
        Path.cwd() / "vibe-housing.json",
        Path(__file__).resolve().parent.parent / "vibe-housing.json",
        Path(__file__).resolve().parent.parent.parent / "vibe-housing.json",
    ])
    for candidate in candidates:
        if candidate.is_file():
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    return {}


@dataclass(frozen=True)
class VibeWorkspaceSpec:
    """Immutable specification of an isolated app slice inside a Housing Project."""

    project_id: str
    region: str
    state_bucket: str
    vpc_network: str
    vpc_subnet: str
    org_tag_namespace: str
    owner_email: str
    owner_slug: str
    app_slug: str
    resource_id: str          # Cloud Run service & AlloyDB Express cluster ID (<= 63 chars)
    runtime_sa_id: str        # GCP Service Account account_id (6..30 chars)
    runtime_sa_email: str
    builder_principal: str    # Workforce Identity principal URI
    db_builder_role: str      # Scoped IAM Postgres role for Antigravity Devbox
    db_runtime_role: str      # Scoped IAM Postgres role for Cloud Run pods
    gcs_managed_folder: str   # gs://<state_bucket>/tenants/<owner_slug>/<app_slug>/


def validate_project_id(project_id: str) -> str:
    pid = project_id.strip().lower()
    if not PROJECT_ID_RE.match(pid):
        raise ValueError(f"Invalid GCP Housing project_id {project_id!r}: must match ^[a-z][a-z0-9-]{{4,28}}[a-z0-9]$.")
    return pid


def derive_owner_slug(authenticated_email: str) -> str:
    """Derives a hyphen-free canonical owner slug from a verified corporate email."""
    email = authenticated_email.strip().lower()
    if "@" not in email:
        raise ValueError(f"Invalid corporate email: {authenticated_email!r}")
    local_part, _ = email.split("@", 1)
    alpha_prefix = re.sub(r"[^a-z0-9]", "", local_part)
    if not alpha_prefix or not alpha_prefix[0].isalpha():
        alpha_prefix = "u" + alpha_prefix
    alpha_prefix = alpha_prefix[:12]
    digest4 = hashlib.sha256(email.encode("utf-8")).hexdigest()[:4]
    slug = f"{alpha_prefix}{digest4}"
    if not OWNER_ALNUM_RE.match(slug):
        raise ValueError(f"Derived owner_slug {slug!r} failed canonical grammar check")
    return slug


def validate_app_slug(app_name: str) -> str:
    """Validates app_slug ensuring single hyphens only (`--` delimiter forbidden)."""
    slug = app_name.strip().lower()
    if "--" in slug or not APP_SLUG_RE.match(slug):
        raise ValueError(
            f"Invalid app_slug {app_name!r}: must match ^[a-z][a-z0-9-]{{1,22}}[a-z0-9]$ "
            "and must NOT contain '--'."
        )
    return slug


def build_workspace_spec(
    authenticated_email: str,
    workforce_sub: str,
    app_name: str,
    region: str | None = None,
    project_id: str | None = None,
    state_bucket: str | None = None,
    vpc_network: str | None = None,
    vpc_subnet: str | None = None,
    org_tag_namespace: str | None = None,
    workforce_pool_id: str | None = None,
    housing_config_path: Path | None = None,
) -> VibeWorkspaceSpec:
    """Constructs all canonical names and scoped principals for a Housing Project app."""
    raw_cfg = load_housing_config(housing_config_path)
    cfg = (
        raw_cfg
        if (not project_id or raw_cfg.get("project_id") == project_id.strip().lower())
        else {}
    )

    resolved_project = validate_project_id(
        project_id or cfg.get("project_id") or SHARED_PROJECT_ID
    )
    resolved_region = (region or cfg.get("region") or os.environ.get("VIBE_REGION") or "us-west1").strip()
    resolved_bucket = resolve_default_state_bucket(
        resolved_project, explicit_bucket=state_bucket or cfg.get("state_bucket")
    )
    resolved_vpc = (vpc_network or cfg.get("vpc_network") or "vibe-shared-vpc").strip()
    cfg_subnet = cfg.get("vpc_subnet") if (not region or cfg.get("region") == resolved_region) else None
    resolved_subnet = (vpc_subnet or cfg_subnet or f"vibe-egress-{resolved_region}").strip()
    resolved_tag_ns = (org_tag_namespace or cfg.get("org_tag_namespace") or ORG_TAG_NAMESPACE).strip()
    resolved_pool = (workforce_pool_id or cfg.get("workforce_pool_id") or DEFAULT_WORKFORCE_POOL).strip()

    owner_slug = derive_owner_slug(authenticated_email)
    app_slug = validate_app_slug(app_name)

    resource_id = f"vibe--{owner_slug}--{app_slug}"
    if len(resource_id) > 63:
        raise ValueError(f"Resource ID exceeds 63-char GCP DNS limit: {resource_id}")

    pair_hash8 = hashlib.sha256(f"{owner_slug}:{app_slug}".encode("utf-8")).hexdigest()[:8]
    runtime_sa_id = f"vrt-{owner_slug[:14]}-{pair_hash8}"
    runtime_sa_email = f"{runtime_sa_id}@{resolved_project}.iam.gserviceaccount.com"

    clean_email = authenticated_email.strip().lower()
    if resolved_pool in ("google-workspace", "workspace", "direct"):
        builder_principal = f"user:{clean_email}"
    else:
        builder_principal = (
            f"principal://iam.googleapis.com/locations/global/"
            f"workforcePools/{resolved_pool}/subject/{workforce_sub}"
        )

    return VibeWorkspaceSpec(
        project_id=resolved_project,
        region=resolved_region,
        state_bucket=resolved_bucket,
        vpc_network=resolved_vpc,
        vpc_subnet=resolved_subnet,
        org_tag_namespace=resolved_tag_ns,
        owner_email=authenticated_email.strip().lower(),
        owner_slug=owner_slug,
        app_slug=app_slug,
        resource_id=resource_id,
        runtime_sa_id=runtime_sa_id,
        runtime_sa_email=runtime_sa_email,
        builder_principal=builder_principal,
        db_builder_role=f"vibe_builder_{owner_slug}",
        db_runtime_role=f"{runtime_sa_id}@{resolved_project}.iam",
        gcs_managed_folder=f"gs://{resolved_bucket}/tenants/{owner_slug}/{app_slug}/",
    )


def generate_iam_bindings(spec: VibeWorkspaceSpec) -> dict[str, Any]:
    """Generates least-privilege ABAC & resource-level IAM bindings for the slice."""
    prefix = f"vibe--{spec.owner_slug}--"
    builder_cel = (
        f"resource.matchTag('{spec.org_tag_namespace}/vibe-owner', '{spec.owner_slug}') && "
        f"("
        f"resource.name.extract('/services/{{svc}}').startsWith('{prefix}') || "
        f"resource.name.extract('/clusters/{{cls}}').startsWith('{prefix}')"
        f")"
    )

    cluster_prefix = (
        f"projects/{spec.project_id}/locations/{spec.region}/clusters/{spec.resource_id}"
    )
    runtime_alloydb_cel = (
        f"resource.name == '{cluster_prefix}' || "
        f"resource.name.startsWith('{cluster_prefix}/')"
    )

    return {
        "resource_tags": {
            f"{spec.org_tag_namespace}/vibe-owner": spec.owner_slug,
            f"{spec.org_tag_namespace}/vibe-app": spec.app_slug,
        },
        "resource_labels": {
            "vibe_owner": spec.owner_slug,
            "vibe_app": spec.app_slug,
            "managed_by": "vibe-provisioner",
        },
        "project_conditional_bindings": [
            {
                "role": "roles/VibeBuilderScopedDeveloper",
                "members": [spec.builder_principal],
                "condition": {
                    "title": f"vibe_owner_{spec.owner_slug}_dual_key",
                    "expression": builder_cel,
                },
            },
            {
                "role": "roles/alloydb.client",
                "members": [f"serviceAccount:{spec.runtime_sa_email}"],
                "condition": {
                    "title": f"vibe_rt_{spec.runtime_sa_id}_single_cluster",
                    "expression": runtime_alloydb_cel,
                },
            },
        ],
        "service_account_resource_bindings": {
            "resource": f"projects/{spec.project_id}/serviceAccounts/{spec.runtime_sa_email}",
            "role": "roles/iam.serviceAccountUser",
            "members": [spec.builder_principal],
        },
        "gcs_managed_folder_bindings": {
            "bucket": spec.state_bucket,
            "managed_folder": f"tenants/{spec.owner_slug}/{spec.app_slug}/",
            "role": "roles/storage.objectUser",
            "members": [
                spec.builder_principal,
                f"serviceAccount:{spec.runtime_sa_email}",
            ],
        },
    }
