"""Server-side `service.yaml` rendering, always followed by the manifest lint gate."""

from __future__ import annotations

from pathlib import Path
import string

from .lint import lint_service_manifest
from .naming import AppNames
from .settings import Settings

ASSETS = Path(__file__).resolve().parent / "assets"


class ManifestPolicyError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def render_manifest(names: AppNames, settings: Settings, image_digest: str, published_day: str) -> str:
    template = string.Template((ASSETS / "service.tmpl.yaml").read_text(encoding="utf-8"))
    manifest = template.substitute(
        RESOURCE_ID=names.resource_id,
        OWNER_SLUG=names.owner_slug,
        OWNER_LABEL=names.owner_label,
        APP_SLUG=names.app_slug,
        PUBLISHED_DAY=published_day,
        PROJECT_ID=settings.project_id,
        REGION=settings.region,
        STATE_BUCKET=settings.state_bucket,
        VPC_NETWORK=settings.vpc_network,
        VPC_SUBNET=settings.vpc_subnet,
        RUNTIME_SA_EMAIL=names.runtime_sa_email,
        APP_IMAGE_DIGEST=image_digest,
        DB_RUNTIME_ROLE_URLENC=names.db_runtime_role.replace("@", "%40"),
    )
    manifest = manifest.replace(
        "gcr.io/alloydb-connectors/alloydb-auth-proxy:latest", settings.proxy_image
    )
    errors = lint_service_manifest(manifest)
    if errors:
        raise ManifestPolicyError(errors)
    return manifest
