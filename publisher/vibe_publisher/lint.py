#!/usr/bin/env python3
"""Static Security, AST Integrity, Connection-Storm, and FinOps Policy Gate.

Runs server-side inside `vibe-publisher` (enforced: a failing bundle is never provisioned
or deployed) and is re-exported as `formal-proofs/vibe_lint.py` for the Z3 suite, tests,
and eval graders. Validates Cloud Run `service.yaml` manifests (via `_UniqueKeySafeLoader`
on `PyYAML` to block duplicate-key and merge-key parser differentials) and application
source / SQL migrations against the invariants proven in `verify_vibe_security.py`.

Note: this is a regex/AST quality and safety gate, not a sandbox. Tenant isolation rests on
the IAM, identity, upload, and database boundaries proven in Z3 (T2, T11-T18).
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
from typing import Any

import yaml

CANONICAL_NAME_RE = re.compile(
    r"^vibe--(?P<owner>[a-z][a-z0-9]{2,19})--(?P<app>[a-z][a-z0-9-]{1,22}[a-z0-9])$"
)

PINGER_PATTERNS = [
    (re.compile(r"setInterval\s*\((?:\(\s*\)|[^)]){0,240}?(SELECT\s+1|prisma\.\$queryRaw|pool\.query)", re.I | re.S),
     "FINOPS_PINGER: Periodic JS timer executing SQL prevents 15m AlloyDB Express auto-pause ($84-$168/mo waste)."),
    (re.compile(r"(@cron|node-cron|APScheduler|BackgroundScheduler)[^;{]{0,240}(SELECT|pool|engine)", re.I | re.S),
     "FINOPS_PINGER: Background cron executing SQL defeats scale-to-zero hibernation."),
    (re.compile(r"def\s+(_vibe_alive|healthz)\b[^:]*:[\s\S]{0,220}\b(SELECT\s+1|session\.execute|conn\.execute)\b", re.I),
     "PROBE_WAKE_BUG: Shallow health endpoint must NOT touch PostgreSQL."),
]

DESTRUCTIVE_SQL_PATTERNS = [
    (re.compile(r"\bDROP\s+(TABLE|COLUMN|SCHEMA)\b", re.I),
     "RING1_DDL_BLOCK: Raw DROP TABLE/COLUMN/SCHEMA detected; move table to `_vibe_recycle_bin` or rename column."),
    (re.compile(r"\bTRUNCATE\s+TABLE\b", re.I),
     "RING1_DDL_BLOCK: Raw TRUNCATE TABLE detected; blocked by Ring-1 V2 trigger."),
    (re.compile(r"\bALTER\s+TRIGGER\b[^;]*\b_vibe_", re.I),
     "RING1_TRIGGER_TAMPER: Renaming or altering `_vibe_*` protection triggers is forbidden."),
    (re.compile(r"set_config\s*\(\s*['\"]app\.iap_user_email['\"]\s*,[^,]+,\s*false\s*\)", re.I),
     "SESSION_GUC_POOL_BLEED: `set_config('app.iap_user_email', ..., false)` leaks identity across pooled connections; pass `true` (transaction-local)."),
    (re.compile(r"headers\.get\s*\(\s*['\"]x-(forwarded-user|user-email)['\"]", re.I),
     "SPOOFABLE_AUTH_HEADER: Never trust `X-Forwarded-User` or `X-User-Email`; extract verified identity from IAP `X-Goog-Authenticated-User-Email`."),
    (re.compile(r"google_columnar_engine_add\s*\([^)]*iceberg", re.I),
     "ICEBERG_COLUMNAR_TRAP: Never call google_columnar_engine_add on Iceberg tables under Express 400MB cap."),
    (re.compile(r"\b(CREATE\s+EXTENSION[^;]*\bage\b|GRAPH_TABLE\s*\()", re.I),
     "UNSUPPORTED_GRAPH_EXT: Apache AGE and SQL/PGQ GRAPH_TABLE are unavailable on AlloyDB; use PG18 WITH RECURSIVE ... SEARCH / CYCLE + ltree."),
    (re.compile(r"<@>[^\n;]{1,80}\bDESC\b", re.I),
     "BM25_SIGN_BUG: pg_textsearch `<@>` returns negative BM25 scores; order `ASC` (with `< 0` predicate), never `DESC`."),
    (re.compile(r"(\b[a-z_][a-z0-9_]*\s+BYTEA\b|data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,)", re.I),
     "BLOB_IN_EXPRESS_TRAP: Never store binary payloads (`BYTEA` or base64 data URIs) inside Express's 20GB cap; store objects in GCS (`$VIBE_STATE_FOLDER/assets/`) and persist `gcs_uri TEXT`."),
    (re.compile(r"(\.make_public\s*\(|entity\s*=\s*['\"]allUsers['\"])", re.I),
     "PUBLIC_GCS_LEAK: Never expose GCS objects publicly (`make_public`/`allUsers`); gate delivery behind IAP + PostgreSQL RLS."),
    (re.compile(r"\balloydb_ai_nl\b", re.I),
     "LEGACY_NL_EXT: Prefer AlloyDB `QueryData` with declarative Context Sets (`templates`, `facets`, `value_searches`) over legacy `alloydb_ai_nl`."),
]

# Applied only to `migrations/*.sql`: tenant DDL must never touch roles, platform schemas,
# or event triggers (defense in depth on top of the non-superuser migration login, Z3 T17).
MIGRATION_PRIVILEGE_PATTERNS = [
    (re.compile(r"\b(SET|RESET)\s+(LOCAL\s+|SESSION\s+)?ROLE\b|\bSESSION\s+AUTHORIZATION\b", re.I),
     "MIGRATION_PRIVILEGE: Migrations must not switch roles (`SET/RESET ROLE`, `SESSION AUTHORIZATION`)."),
    (re.compile(r"\b(CREATE|ALTER|DROP)\s+(ROLE|USER|EVENT\s+TRIGGER)\b|\bALTER\s+SYSTEM\b", re.I),
     "MIGRATION_PRIVILEGE: Migrations must not manage roles, event triggers, or server settings."),
    (re.compile(r"\b_vibe_(security|publish)\b", re.I),
     "MIGRATION_PRIVILEGE: Migrations must not reference platform schemas `_vibe_security` / `_vibe_publish`."),
    (re.compile(r"\b(COMMIT|ROLLBACK)\b|\bSTART\s+TRANSACTION\b", re.I),
     "MIGRATION_TXN_CONTROL: Migrations run inside a publisher-managed transaction; remove COMMIT/ROLLBACK."),
]

SKIP_SOURCE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".next", "dist", "build", ".vibe_kit",
}
# Server-side enforcement scans build output dirs too, so code cannot be hidden in them.
STRICT_SKIP_SOURCE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """PyYAML SafeLoader subclass that rejects duplicate keys and `<<` merge keys."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(
                    None, None, "MANIFEST_UNSAFE_YAML: YAML merge key `<<` is forbidden.", key_node.start_mark
                )
            key = self.construct_object(key_node, deep=deep)
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    None, None, f"MANIFEST_DUPLICATE_KEY: Duplicate YAML key {key!r}.", key_node.start_mark
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def extract_container_env(container: dict[str, Any]) -> dict[str, str]:
    env_map: dict[str, str] = {}
    for entry in container.get("env") or []:
        if isinstance(entry, dict) and "name" in entry:
            env_map[str(entry["name"])] = str(entry.get("value", ""))
    return env_map


def lint_service_manifest(manifest_text: str) -> list[str]:
    """Checks Cloud Run service AST against formal namespace, SA, digest, IAP, VPC, and pool invariants."""
    try:
        docs = list(yaml.load_all(manifest_text, Loader=_UniqueKeySafeLoader))
    except yaml.YAMLError as exc:
        return [f"MANIFEST_SYNTAX: {exc}"]

    if len(docs) != 1 or not isinstance(docs[0], dict):
        return ["MANIFEST_SYNTAX: Expected a single Knative Service mapping document."]

    doc = docs[0]
    errors: list[str] = []

    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    svc_annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), dict) else {}
    svc_name = str(metadata.get("name", ""))

    owner_slug = ""
    app_slug = ""
    name_match = CANONICAL_NAME_RE.match(svc_name) if svc_name else None
    if not svc_name:
        errors.append("MANIFEST_NAME: Missing metadata.name in service.yaml.")
    elif not name_match or "--" in svc_name.split("--", 2)[-1]:
        errors.append(
            f"MANIFEST_NAMESPACE: Service name {svc_name!r} violates canonical "
            "`vibe--<alnum_owner>--<app>` collision-free grammar."
        )
    else:
        owner_slug = name_match.group("owner")
        app_slug = name_match.group("app")

    iap_val = svc_annotations.get("run.googleapis.com/iap-enabled")
    if str(iap_val).lower() != "true":
        errors.append('SECURITY_IAP: `metadata.annotations["run.googleapis.com/iap-enabled"]: "true"` is mandatory.')

    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    tmpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
    tmpl_meta = tmpl.get("metadata") if isinstance(tmpl.get("metadata"), dict) else {}
    tmpl_ann = tmpl_meta.get("annotations") if isinstance(tmpl_meta.get("annotations"), dict) else {}
    pod_spec = tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else {}

    if tmpl_ann.get("run.googleapis.com/vpc-access-egress") != "private-ranges-only":
        errors.append("SECURITY_VPC: `vpc-access-egress: private-ranges-only` is mandatory.")

    # Verify dedicated per-tenant Runtime Service Account (never default compute, deployer, or provisioner SA)
    sa_name = str(pod_spec.get("serviceAccountName", ""))
    if not sa_name:
        errors.append("RUNTIME_SA_SCOPE: `spec.template.spec.serviceAccountName` must be explicitly set.")
    elif owner_slug:
        expected_sa_re = re.compile(
            rf"^(vrt|sa)-{re.escape(owner_slug[:14])}-[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$"
        )
        if not expected_sa_re.match(sa_name):
            errors.append(
                f"RUNTIME_SA_SCOPE: `serviceAccountName` {sa_name!r} must be a dedicated tenant runtime SA "
                f"matching owner prefix `{owner_slug[:14]}` (never shared deployer/provisioner/default SA)."
            )

    min_scale_raw = tmpl_ann.get("autoscaling.knative.dev/minScale")
    if str(min_scale_raw) != "0":
        errors.append('FINOPS_MINSCALE: `minScale` MUST be "0" so idle pods do not hold DB pools open.')

    max_scale_raw = tmpl_ann.get("autoscaling.knative.dev/maxScale")

    containers_list = pod_spec.get("containers") if isinstance(pod_spec.get("containers"), list) else []
    containers_by_name: dict[str, dict[str, Any]] = {}
    for c in containers_list:
        if isinstance(c, dict) and "name" in c:
            cname = str(c["name"])
            if cname in containers_by_name:
                errors.append(f"MANIFEST_DUPLICATE_CONTAINER: Duplicate container `{cname}`.")
            containers_by_name[cname] = c

    app_c = containers_by_name.get("app", {})
    prx_c = containers_by_name.get("alloydb-proxy", {})

    app_image = str(app_c.get("image", ""))
    if "@sha256:" not in app_image:
        errors.append("IMMUTABLE_DIGEST: `app.image` must be pinned to an immutable `@sha256:` digest.")

    app_env = extract_container_env(app_c)
    pool_min_raw = app_env.get("VIBE_DB_POOL_MIN", "0")
    pool_max_raw = app_env.get("VIBE_DB_POOL_MAX")

    if str(pool_min_raw) != "0":
        errors.append('FINOPS_POOL_MIN: `VIBE_DB_POOL_MIN` must be "0" so idle pods allow Express hibernation.')

    if max_scale_raw is None or not pool_max_raw:
        errors.append("CONN_CAP: Both `maxScale` and `VIBE_DB_POOL_MAX` must be explicitly set.")
    else:
        try:
            max_scale = int(str(max_scale_raw))
            pool_max = int(str(pool_max_raw))
            worst_case_conns = max_scale * pool_max
            if max_scale < 1 or pool_max < 1 or worst_case_conns > 120:
                errors.append(
                    f"CONN_STORM_OVERFLOW: maxScale({max_scale}) * VIBE_DB_POOL_MAX({pool_max}) = "
                    f"{worst_case_conns} > 120 runtime role connection limit (Express hard cap = 200)."
                )
        except ValueError:
            errors.append("CONN_CAP: `maxScale` and `VIBE_DB_POOL_MAX` must be integers.")

    db_url = app_env.get("DATABASE_URL", "")
    if "127.0.0.1:5432" not in db_url:
        errors.append("AUTH_PROXY_BYPASS: App DATABASE_URL must route through AlloyDB Auth Proxy (`127.0.0.1:5432`).")

    ct_m = re.search(r"connect_timeout=(\d+)", db_url)
    if not ct_m or int(ct_m.group(1)) < 35:
        errors.append("COLD_WAKE_TIMEOUT: `connect_timeout` must be >= 35s to survive ~20s Express wake-up.")

    state_folder = app_env.get("VIBE_STATE_FOLDER")
    if state_folder is not None and owner_slug and app_slug:
        expected_folder_re = re.compile(
            rf"^gs://[a-z0-9._-]+/tenants/{re.escape(owner_slug)}/{re.escape(app_slug)}/$"
        )
        if not expected_folder_re.match(state_folder):
            errors.append(
                f"GCS_TENANT_FOLDER_MATCH: `VIBE_STATE_FOLDER` {state_folder!r} must match "
                f"`gs://<bucket>/tenants/{owner_slug}/{app_slug}/` (with trailing `/`)."
            )

    startup_probe = app_c.get("startupProbe") if isinstance(app_c.get("startupProbe"), dict) else {}
    http_get = startup_probe.get("httpGet") if isinstance(startup_probe.get("httpGet"), dict) else {}
    if http_get.get("path") != "/_vibe/alive":
        errors.append("SHALLOW_PROBE: Cloud Run `app.startupProbe.httpGet.path` must target `/_vibe/alive`.")

    liveness = app_c.get("livenessProbe") if isinstance(app_c.get("livenessProbe"), dict) else None
    if liveness is not None:
        live_get = liveness.get("httpGet") if isinstance(liveness.get("httpGet"), dict) else {}
        if live_get.get("path") != "/_vibe/alive":
            errors.append("SHALLOW_PROBE: Cloud Run `app.livenessProbe.httpGet.path` must target `/_vibe/alive`.")

    proxy_args = [str(a) for a in (prx_c.get("args") or [])]
    if "--psc" not in proxy_args or "--auto-iam-authn" not in proxy_args or "--address=127.0.0.1" not in proxy_args:
        errors.append(
            "AUTH_PROXY_FLAGS: AlloyDB Auth Proxy `args` requires `--psc`, `--auto-iam-authn`, and `--address=127.0.0.1`."
        )
    if svc_name and not any(f"/clusters/{svc_name}/instances/" in a for a in proxy_args):
        errors.append(
            f"PROXY_CLUSTER_MATCH: AlloyDB Auth Proxy `args` must target `/clusters/{svc_name}/instances/` "
            "(cross-tenant sidecar wiring forbidden)."
        )

    return errors


def lint_source_tree(src_dir: Path, *, strict: bool = False) -> list[str]:
    """Scans source & SQL migrations for pingers, RLS bleed, header spoofing, and destructive DDL.

    `strict=True` (server-side enforcement) scans `dist/`, `build/` and `.next/` too and never
    skips files by name, so tenant code cannot evade the gate by renaming or relocating it.
    """
    errors: list[str] = []
    if not src_dir.exists():
        return errors

    skip_dirs = STRICT_SKIP_SOURCE_DIRS if strict else SKIP_SOURCE_DIRS
    skip_names = set() if strict else {"vibe_lint.py", "lint.py", "platform_bootstrap_v2.sql"}
    for path in sorted(src_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src_dir)
        if set(rel.parts) & skip_dirs:
            continue
        if path.name in skip_names or path.suffix not in {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".sql"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix == ".sql":
            content = re.sub(r"--[^\n]*", "", content)
        elif path.suffix == ".py":
            content = re.sub(r"#[^\n]*", "", content)
        patterns = PINGER_PATTERNS + DESTRUCTIVE_SQL_PATTERNS
        if path.suffix == ".sql" and rel.parts[:1] == ("migrations",):
            patterns = patterns + MIGRATION_PRIVILEGE_PATTERNS
        for regex, msg in patterns:
            if regex.search(content):
                errors.append(f"{rel if strict else path}: {msg}")
    return errors


def lint_bundle(bundle_root: Path) -> list[str]:
    """Server-side gate for an uploaded source bundle (enforced before any provisioning)."""
    errors: list[str] = []
    if not (bundle_root / "Dockerfile").is_file():
        errors.append("BUNDLE_LAYOUT: A `Dockerfile` is required at the bundle root.")
    errors.extend(lint_source_tree(bundle_root, strict=True))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Vibe Factory Cloud Run & AlloyDB Express posture.")
    parser.add_argument("--service-yaml", type=Path, required=True)
    parser.add_argument("--src-dir", type=Path, default=Path("./src"))
    args = parser.parse_args()

    manifest_text = args.service_yaml.read_text(encoding="utf-8")
    violations = lint_service_manifest(manifest_text) + lint_source_tree(args.src_dir)

    if violations:
        print("VIBE POLICY GATE FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  [x] {v}", file=sys.stderr)
        return 1

    print("VIBE POLICY GATE PASSED: All security, connection-cap, and scale-to-zero invariants verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
