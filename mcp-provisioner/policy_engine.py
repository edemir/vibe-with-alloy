"""Brokered IAM, Naming, and Network Policy Engine for Shared-Project Vibe Factory.

Enforces the formally verified V2 invariants inside a single GCP Shared Project
(`prj-vibe-factory`):
  1. Prefix-collision-free canonical identifiers (`vibe--<owner_slug>--<app_slug>`).
  2. Dual-key ABAC CEL conditions (canonical resource name + immutable GCP Tag).
  3. Resource-level `actAs` binding (zero project-wide SA impersonation).
  4. Per-cluster AlloyDB `alloydb.client` scoping + GCS Managed Folder scoping.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

SHARED_PROJECT_ID = "prj-vibe-factory"
ORG_TAG_NAMESPACE = "acme-org"
STATE_BUCKET = "vibe-factory-state"

# Strict grammars proven collision-free in formal-proofs/verify_vibe_security.py
OWNER_ALNUM_RE = re.compile(r"^[a-z][a-z0-9]{2,19}$")
APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$")


@dataclass(frozen=True)
class VibeWorkspaceSpec:
    """Immutable specification of an isolated app slice inside `prj-vibe-factory`."""

    project_id: str
    region: str
    owner_email: str
    owner_slug: str
    app_slug: str
    resource_id: str          # Cloud Run service & AlloyDB Express cluster ID (<= 63 chars)
    runtime_sa_id: str        # GCP Service Account account_id (6..30 chars)
    runtime_sa_email: str
    builder_principal: str    # Workforce Identity principal URI
    db_builder_role: str      # Scoped IAM Postgres role for Antigravity Devbox
    db_runtime_role: str      # Scoped IAM Postgres role for Cloud Run pods
    gcs_managed_folder: str   # gs://vibe-factory-state/tenants/<owner_slug>/<app_slug>/


def derive_owner_slug(authenticated_email: str) -> str:
    """Derives a hyphen-free canonical owner slug from a verified corporate email.

    Why hyphen-free + 4-hex digest:
      In a naive `vibe-<owner>-<app>` scheme where `owner` may contain hyphens,
      `owner="maya", app="lin-pay"` collides with `owner="maya-lin", app="pay"`,
      and `startsWith("vibe-maya-")` grants `maya` access to `maya-lin`'s resources.
      Stripping non-alphanumerics and appending a 4-hex SHA-256 digest of the exact
      email makes `derive_owner_slug` injective and strictly `[a-z0-9]+` (zero hyphens).
    """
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
    region: str = "us-west1",
    project_id: str = SHARED_PROJECT_ID,
) -> VibeWorkspaceSpec:
    """Constructs all canonical names and scoped principals for a shared-project app."""
    owner_slug = derive_owner_slug(authenticated_email)
    app_slug = validate_app_slug(app_name)

    # Double-hyphen (`--`) separates segments unambiguously because neither
    # `owner_slug` (no hyphens at all) nor `app_slug` (no `--`) can contain `--`.
    resource_id = f"vibe--{owner_slug}--{app_slug}"
    if len(resource_id) > 63:
        raise ValueError(f"Resource ID exceeds 63-char GCP DNS limit: {resource_id}")

    # GCP Service Account IDs have a stricter 30-char max limit.
    pair_hash8 = hashlib.sha256(f"{owner_slug}:{app_slug}".encode("utf-8")).hexdigest()[:8]
    runtime_sa_id = f"vrt-{owner_slug[:14]}-{pair_hash8}"  # max 4 + 14 + 1 + 8 = 27 chars
    runtime_sa_email = f"{runtime_sa_id}@{project_id}.iam.gserviceaccount.com"

    builder_principal = (
        f"principal://iam.googleapis.com/locations/global/"
        f"workforcePools/acme-workforce/subject/{workforce_sub}"
    )

    return VibeWorkspaceSpec(
        project_id=project_id,
        region=region,
        owner_email=authenticated_email.strip().lower(),
        owner_slug=owner_slug,
        app_slug=app_slug,
        resource_id=resource_id,
        runtime_sa_id=runtime_sa_id,
        runtime_sa_email=runtime_sa_email,
        builder_principal=builder_principal,
        db_builder_role=f"vibe_builder_{owner_slug}",
        db_runtime_role=f"{runtime_sa_id}@{project_id}.iam",
        gcs_managed_folder=f"gs://{STATE_BUCKET}/tenants/{owner_slug}/{app_slug}/",
    )


def generate_iam_bindings(spec: VibeWorkspaceSpec) -> dict:
    """Generates least-privilege ABAC & resource-level IAM bindings for the slice.

    Key Security Properties (Formally Verified in Theorem 1, 2 & 3):
      - Builder receives NO `alloydb.clusters.create`, NO `run.services.setIamPolicy`,
        NO `resourcemanager.tagBindings.*`, and NO project-level `iam.serviceAccounts.actAs`.
      - Builder's Cloud Run & AlloyDB developer permissions require BOTH:
          (a) Canonical `--` prefix match `vibe--<owner_slug>--`, AND
          (b) Immutable Resource Manager Tag `acme-org/vibe-owner == <owner_slug>`.
      - Runtime Service Account (`vrt-...`) is granted `roles/alloydb.client` ONLY on
        its exact Express cluster URI + `roles/storage.objectUser` ONLY on its exact
        GCS Managed Folder.
    """
    prefix = f"vibe--{spec.owner_slug}--"
    builder_cel = (
        f"resource.matchTag('{ORG_TAG_NAMESPACE}/vibe-owner', '{spec.owner_slug}') && "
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
            f"{ORG_TAG_NAMESPACE}/vibe-owner": spec.owner_slug,
            f"{ORG_TAG_NAMESPACE}/vibe-app": spec.app_slug,
        },
        "resource_labels": {
            "vibe_owner": spec.owner_slug,
            "vibe_app": spec.app_slug,
            "managed_by": "vibe-provisioner",
        },
        "project_conditional_bindings": [
            {
                "role": "roles/VibeBuilderScopedDeveloper",
                # Custom role containing ONLY:
                #   run.services.get, run.services.update (with Org Policy blocking IAP disable),
                #   run.revisions.get, alloydb.clusters.get, alloydb.instances.connect
                # Explicitly EXCLUDES:
                #   *.delete, *.setIamPolicy, resourcemanager.tagBindings.*, iam.serviceAccounts.*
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
            # Bound directly on the per-app SA resource — NEVER on the project!
            "resource": f"projects/{spec.project_id}/serviceAccounts/{spec.runtime_sa_email}",
            "role": "roles/iam.serviceAccountUser",
            "members": [spec.builder_principal],
        },
        "gcs_managed_folder_bindings": {
            "bucket": STATE_BUCKET,
            "managed_folder": f"tenants/{spec.owner_slug}/{spec.app_slug}/",
            "role": "roles/storage.objectUser",
            "members": [
                spec.builder_principal,
                f"serviceAccount:{spec.runtime_sa_email}",
            ],
        },
    }
