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
    (re.compile(r"embedding\s*\([^;\n]*['\"]gemini-embedding-001['\"][^;\n]*\)\s*::\s*vector\s*\(\s*768\s*\)", re.I),
     "EMBEDDING_DIM_MISMATCH: `gemini-embedding-001` returns 3072 dimensions by default; use `vector(3072)` (or `text-embedding-005` for fast `vector(768)`)."),
    (re.compile(r"embedding\s*\([^;\n]*['\"]text-embedding-005['\"][^;\n]*\)\s*::\s*vector\s*\(\s*3072\s*\)", re.I),
     "EMBEDDING_DIM_MISMATCH: `text-embedding-005` returns 768 dimensions; use `vector(768)` (or `gemini-embedding-001` for `vector(3072)`)."),
    (re.compile(r"(\b[a-z_][a-z0-9_]*\s+BYTEA\b|data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,)", re.I),
     "BLOB_IN_EXPRESS_TRAP: Never store binary payloads (`BYTEA` or base64 data URIs) inside Express's 20GB cap; store objects in GCS (`$VIBE_STATE_FOLDER/assets/`) and persist `gcs_uri TEXT`."),
    (re.compile(r"(\.make_public\s*\(|entity\s*=\s*['\"]allUsers['\"])", re.I),
     "PUBLIC_GCS_LEAK: Never expose GCS objects publicly (`make_public`/`allUsers`); gate delivery behind IAP + PostgreSQL RLS."),
    (re.compile(r"\balloydb_ai_nl\b", re.I),
     "LEGACY_NL_EXT: Prefer AlloyDB `QueryData` with declarative Context Sets (`templates`, `facets`, `value_searches`) over legacy `alloydb_ai_nl`."),
    (re.compile(r"(sqlite3\.connect|aiosqlite\.connect|better-sqlite3|new\s+Database|new\s+PGlite)\s*\([^)\n]*(VIBE_UPLOADS_DIR|uploads_dir|uploadsDir|/data/uploads)", re.I),
     "GCSFUSE_DB_LOCK_TRAP: Never open SQLite or PGlite on `$VIBE_UPLOADS_DIR` (`/data/uploads`); Cloud Storage FUSE has no file locking. Use `DATABASE_URL` in cloud mode."),
    (re.compile(
        r"(express\.static|StaticFiles\s*\(|fastifyStatic|serveStatic|http\.FileServer)\s*\(?[^;\n]{0,160}"
        r"(VIBE_UPLOADS_DIR|uploadsDir|uploads_dir|/data/uploads)",
        re.I,
    ),
     "UNAUTHENTICATED_UPLOADS_STATIC_MOUNT: Never serve `$VIBE_UPLOADS_DIR` (`/data/uploads`) via a static directory mount (`express.static` / `StaticFiles`); serve downloads through a route that queries the table row first so PostgreSQL RLS enforces ownership."),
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

    db_url_entry = next(
        (e for e in (app_c.get("env") or []) if isinstance(e, dict) and e.get("name") == "DATABASE_URL"),
        None,
    )
    if not isinstance(db_url_entry, dict):
        errors.append("AUTH_PROXY_BYPASS: App DATABASE_URL must be configured via Secret Manager or loopback Auth Proxy.")
    elif isinstance(db_url_entry.get("valueFrom"), dict):
        sref = db_url_entry["valueFrom"].get("secretKeyRef")
        sname = str(sref.get("name", "")) if isinstance(sref, dict) else ""
        skey = str(sref.get("key", "")) if isinstance(sref, dict) else ""
        if not svc_name or sname != f"{svc_name}--db-url" or not skey:
            errors.append(
                f"DB_SECRET_SCOPE: `DATABASE_URL` secretKeyRef {sname!r} must reference only "
                f"`{svc_name}--db-url` (cross-tenant DB secret reference forbidden)."
            )
    else:
        db_url = str(db_url_entry.get("value", ""))
        if re.search(r"://[^/@]+:[^/@]+@", db_url):
            errors.append("PLAINTEXT_DB_PASSWORD: Never embed a plaintext database password in `service.yaml`; use `valueFrom.secretKeyRef`.")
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

    if prx_c and not re.search(r"@sha256:[0-9a-f]{64}$", str(prx_c.get("image", ""))):
        errors.append("IMMUTABLE_DIGEST: `alloydb-proxy.image` must be pinned to an immutable `@sha256:` digest.")

    volumes = pod_spec.get("volumes") if isinstance(pod_spec.get("volumes"), list) else []
    for vol in volumes:
        csi = vol.get("csi") if isinstance(vol, dict) and isinstance(vol.get("csi"), dict) else None
        if csi is None:
            errors.append("GCS_TENANT_MOUNT: Only Cloud Storage (gcsfuse) volumes are allowed.")
            continue
        attrs = csi.get("volumeAttributes") if isinstance(csi.get("volumeAttributes"), dict) else {}
        opts = [o.strip() for o in str(attrs.get("mountOptions", "")).split(",") if o.strip()]
        only_dirs = [o.split("=", 1)[1] for o in opts if o.startswith("only-dir=")]
        expected_bucket = ""
        if state_folder:
            expected_bucket = state_folder.removeprefix("gs://").split("/", 1)[0]
        if (
            csi.get("driver") != "gcsfuse.run.googleapis.com"
            or not owner_slug or not app_slug
            or only_dirs != [f"tenants/{owner_slug}/{app_slug}"]
            or str(attrs.get("bucketName", "")) != expected_bucket
        ):
            errors.append(
                "GCS_TENANT_MOUNT: Storage volumes must mount exactly `only-dir=tenants/<owner>/<app>` of the "
                "state bucket named in `VIBE_STATE_FOLDER` (never the bucket root or another tenant's folder)."
            )

    proxy_args = [str(a) for a in (prx_c.get("args") or [])]
    if "--psc" not in proxy_args or "--address=127.0.0.1" not in proxy_args or "--lazy-refresh" not in proxy_args:
        errors.append(
            "AUTH_PROXY_FLAGS: AlloyDB Auth Proxy `args` requires `--psc`, `--lazy-refresh`, and `--address=127.0.0.1`."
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


# Without a Dockerfile, Google Cloud buildpacks build the app; they need one of these at the root.
BUILDPACK_MARKERS = (
    "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "go.mod", "Procfile",
    "main.py", "app.py", "pom.xml", "build.gradle", "Gemfile", "composer.json",
)


_SQLITE_USAGE_RE = re.compile(
    r"\b(sqlite3\.connect|aiosqlite\.connect|better-sqlite3|sql\.js)\b", re.I
)
_SQLITE_MAGIC = b"SQLite format 3\x00"


def lint_bundle(bundle_root: Path) -> list[str]:
    """Server-side gate for an uploaded source bundle (enforced before any provisioning)."""
    errors: list[str] = []
    if not (bundle_root / "Dockerfile").is_file() and not any(
        (bundle_root / m).is_file() for m in BUILDPACK_MARKERS
    ):
        errors.append(
            "BUNDLE_LAYOUT: Nothing to build. Put the app at the bundle root with a `package.json` "
            "(Node), `requirements.txt`/`pyproject.toml` (Python), or `go.mod`, or add a `Dockerfile`."
        )
    errors.extend(lint_source_tree(bundle_root, strict=True))

    sqlite_files: list[str] = []
    sqlite_sources: list[str] = []
    has_database_url = False
    for path in sorted(bundle_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(bundle_root)
        if set(rel.parts) & STRICT_SKIP_SOURCE_DIRS:
            continue
        if path.suffix.lower() in {".sqlite", ".sqlite3"}:
            sqlite_files.append(str(rel))
            continue
        if path.suffix.lower() == ".db":
            try:
                with path.open("rb") as fh:
                    if fh.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC:
                        sqlite_files.append(str(rel))
                        continue
            except OSError:
                pass
        if path.suffix in {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "DATABASE_URL" in text:
                has_database_url = True
            if _SQLITE_USAGE_RE.search(text):
                sqlite_sources.append(str(rel))

    if sqlite_files:
        errors.append(
            f"SQLITE_BINARY_IN_BUNDLE: Remove local SQLite database file(s) ({', '.join(sqlite_files[:5])}) "
            "before publishing (exclude `data/` or `*.db`); port the schema to `migrations/0001_init.sql` "
            "and optionally export rows to `seed/<table>.jsonl`."
        )
    if sqlite_sources and not has_database_url:
        errors.append(
            f"UNPORTED_SQLITE_APP: Found SQLite usage in {', '.join(sqlite_sources[:5])} without `DATABASE_URL`. "
            "Cloud Run's local filesystem is ephemeral (writes are lost on restart). Keep SQLite for local "
            "mode if desired, port the schema to `migrations/0001_init.sql`, and connect via `DATABASE_URL` "
            "when `VIBE_MODE == 'cloud'`."
        )
    return errors


_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([a-z_][a-z0-9_]*)\"?\s*\(", re.I
)
_ADD_OWNER_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:public\.)?\"?([a-z_][a-z0-9_]*)\"?"
    r"[^;]*?\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?owner_email\b", re.I | re.S
)
_POLICY_RE = re.compile(
    r"\bCREATE\s+POLICY\s+\S+\s+ON\s+(?:public\.)?\"?([a-z_][a-z0-9_]*)\"?", re.I
)


def _paren_body(sql: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(sql)):
        if sql[i] == "(":
            depth += 1
        elif sql[i] == ")":
            depth -= 1
            if depth == 0:
                return sql[open_idx + 1:i]
    return sql[open_idx + 1:]


def classify_tables(migrations: list[tuple[str, str]]) -> dict[str, str]:
    """Predicts how the publisher's owner convention will treat each table (dry-run report).

    - ``private``: has an ``owner_email`` column and no custom policy → each user sees only
      their own rows (the publisher adds the default, index, and RLS policy).
    - ``custom``: the migrations declare their own policies → used as written, RLS forced on.
    - ``shared``: no ``owner_email`` → every signed-in user of the app can read and change all rows.
    """
    owner: set[str] = set()
    tables: list[str] = []
    policies: set[str] = set()
    for _, sql in migrations:
        sql = re.sub(r"--[^\n]*", "", sql)
        for m in _CREATE_TABLE_RE.finditer(sql):
            name = m.group(1).lower()
            if name not in tables:
                tables.append(name)
            if re.search(r"\bowner_email\b", _paren_body(sql, m.end() - 1), re.I):
                owner.add(name)
        owner.update(t.lower() for t in _ADD_OWNER_RE.findall(sql))
        policies.update(t.lower() for t in _POLICY_RE.findall(sql))
    return {
        t: "custom" if t in policies else "private" if t in owner else "shared"
        for t in tables
    }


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
