"""Server-side `service.yaml` rendering, always followed by the manifest lint gate."""

from __future__ import annotations

import json
from pathlib import Path
import string

from .lint import lint_service_manifest
from .naming import AppNames
from .settings import Settings

ASSETS = Path(__file__).resolve().parent / "assets"
_NODE_PG_PACKAGES = frozenset({"pg", "@prisma/adapter-pg"})


class ManifestPolicyError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def detect_pgsslmode(bundle_root: Path | None) -> str:
    """Return the container PGSSLMODE for direct PSC TLS connections.

    `libpq` drivers (psycopg, asyncpg, pgx, postgres.js, psql) treat `require`
    as TLS-encrypted without public-CA verification, which matches AlloyDB's
    private cluster CA. `node-postgres` (`pg` v8.x) is the lone outlier: it
    treats `PGSSLMODE=require` as `verify-full` and rejects AlloyDB's private CA
    unless `PGSSLMODE=no-verify` (or an explicit `ssl: { rejectUnauthorized: false }`
    config) is set. Return `no-verify` when the bundle declares `pg` without
    `postgres` (postgres.js) so Node `pg` apps work with zero extra TLS boilerplate.
    """
    if bundle_root is None:
        return "require"
    candidates = [bundle_root / "package.json"]
    if not candidates[0].is_file():
        candidates = sorted(p for p in bundle_root.glob("*/package.json") if p.is_file())
    for pkg_path in candidates:
        if not pkg_path.is_file():
            continue
        try:
            data = json.loads(pkg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        deps: dict[str, object] = {}
        for section in ("dependencies", "optionalDependencies"):
            raw = data.get(section)
            if isinstance(raw, dict):
                deps.update(raw)
        if any(pkg in deps for pkg in _NODE_PG_PACKAGES) and "postgres" not in deps:
            return "no-verify"
    return "require"


def render_manifest(
    names: AppNames,
    settings: Settings,
    image_digest: str,
    published_day: str,
    *,
    pgsslmode: str = "require",
) -> str:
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
        DB_URL_SECRET=names.db_url_secret,
        PGSSLMODE=pgsslmode,
    )
    errors = lint_service_manifest(manifest)
    if errors:
        raise ManifestPolicyError(errors)
    return manifest
