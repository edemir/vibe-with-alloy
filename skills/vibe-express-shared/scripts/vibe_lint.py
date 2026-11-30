#!/usr/bin/env python3
"""Static Security, Connection-Storm, and FinOps Policy Gate (`vibe_lint.py`).

Blocks deployment to `prj-vibe-factory` if any formal safety assumption required
by Theorems 1-6 is violated in `service.yaml` or application source code.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

CANONICAL_NAME_RE = re.compile(
    r"^vibe--(?P<owner>[a-z][a-z0-9]{2,19})--(?P<app>[a-z][a-z0-9-]{1,22}[a-z0-9])$"
)

PINGER_PATTERNS = [
    (re.compile(r"setInterval\s*\([^)]{0,240}(SELECT\s+1|prisma\.\$queryRaw|pool\.query)", re.I | re.S),
     "FINOPS_PINGER: Periodic JS timer executing SQL prevents 15m AlloyDB Express auto-pause ($84-$168/mo waste)."),
    (re.compile(r"(@cron|node-cron|APScheduler|BackgroundScheduler)[^;{]{0,240}(SELECT|pool|engine)", re.I | re.S),
     "FINOPS_PINGER: Background cron executing SQL defeats scale-to-zero hibernation."),
    (re.compile(r"def\s+(_vibe_alive|healthz)\b[^:]*:[\s\S]{0,220}\b(SELECT\s+1|session\.execute|conn\.execute)\b", re.I),
     "PROBE_WAKE_BUG: Shallow health endpoint must NOT touch PostgreSQL."),
]

DESTRUCTIVE_SQL_PATTERNS = [
    (re.compile(r"\bDROP\s+(TABLE|COLUMN)\b", re.I),
     "RING1_DDL_BLOCK: Raw DROP TABLE/COLUMN detected; move table to `_vibe_recycle_bin` or rename column."),
    (re.compile(r"\bTRUNCATE\s+TABLE\b", re.I),
     "RING1_DDL_BLOCK: Raw TRUNCATE TABLE detected; blocked by Ring-1 V2 trigger."),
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


def lint_service_manifest(manifest_text: str) -> list[str]:
    """Checks Cloud Run service YAML against formal connection, IAP, and VPC invariants."""
    errors: list[str] = []

    name_match = re.search(r"^\s*name:\s*['\"]?([^\s#'\"]+)", manifest_text, re.M)
    if not name_match:
        errors.append("MANIFEST_NAME: Missing metadata.name in service.yaml.")
    else:
        svc_name = name_match.group(1)
        if not CANONICAL_NAME_RE.match(svc_name) or "--" in svc_name.split("--", 2)[-1]:
            errors.append(
                f"MANIFEST_NAMESPACE: Service name {svc_name!r} violates canonical "
                "`vibe--<alnum_owner>--<app>` collision-free grammar."
            )

    if not re.search(r'run\.googleapis\.com/iap-enabled:\s*["\']true["\']', manifest_text):
        errors.append("SECURITY_IAP: `run.googleapis.com/iap-enabled: \"true\"` is mandatory.")

    if not re.search(r"run\.googleapis\.com/vpc-access-egress:\s*private-ranges-only", manifest_text):
        errors.append("SECURITY_VPC: `vpc-access-egress: private-ranges-only` is mandatory.")

    min_scale = re.search(r'autoscaling\.knative\.dev/minScale:\s*["\']?(\d+)', manifest_text)
    if not min_scale or int(min_scale.group(1)) != 0:
        errors.append("FINOPS_MINSCALE: `minScale` MUST be \"0\" so idle pods don't hold DB pools open.")

    max_scale_m = re.search(r'autoscaling\.knative\.dev/maxScale:\s*["\']?(\d+)', manifest_text)
    pool_size_m = re.search(r'name:\s*DEFAULT_POOL_SIZE\s*\n\s*value:\s*["\']?(\d+)', manifest_text)
    reserve_m = re.search(r'name:\s*RESERVE_POOL_SIZE\s*\n\s*value:\s*["\']?(\d+)', manifest_text)

    if not max_scale_m or not pool_size_m:
        errors.append("CONN_CAP: Both `maxScale` and PgBouncer `DEFAULT_POOL_SIZE` must be explicitly set.")
    else:
        max_scale = int(max_scale_m.group(1))
        pool_size = int(pool_size_m.group(1))
        reserve_size = int(reserve_m.group(1)) if reserve_m else 0
        worst_case_conns = max_scale * (pool_size + reserve_size)
        if worst_case_conns > 135:
            errors.append(
                f"CONN_STORM_OVERFLOW: maxScale({max_scale}) * pool({pool_size}+{reserve_size}) = "
                f"{worst_case_conns} > 135 runtime role connection limit (Express hard cap = 200)."
            )

    if "127.0.0.1:6432" not in manifest_text:
        errors.append("PGBOUNCER_BYPASS: App DATABASE_URL must route through PgBouncer (`127.0.0.1:6432`).")

    ct_m = re.search(r"connect_timeout=(\d+)", manifest_text)
    if not ct_m or int(ct_m.group(1)) < 35:
        errors.append("COLD_WAKE_TIMEOUT: `connect_timeout` must be >= 35s to survive ~20s Express wake-up.")

    if "/_vibe/alive" not in manifest_text:
        errors.append("SHALLOW_PROBE: Cloud Run probes must target `/_vibe/alive`.")

    if "--psc" not in manifest_text or "--auto-iam-authn" not in manifest_text:
        errors.append("AUTH_PROXY_FLAGS: AlloyDB Auth Proxy requires `--psc` and `--auto-iam-authn`.")

    return errors


def lint_source_tree(src_dir: Path) -> list[str]:
    """Scans source & SQL migrations for pingers and destructive DDL."""
    errors: list[str] = []
    if not src_dir.exists():
        return errors

    for path in sorted(src_dir.rglob("*")):
        if not path.is_file() or path.name == "vibe_lint.py" or path.suffix not in {".py", ".ts", ".tsx", ".js", ".sql"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix == ".sql":
            content = re.sub(r"--[^\n]*", "", content)
        elif path.suffix == ".py":
            content = re.sub(r"#[^\n]*", "", content)
        for regex, msg in PINGER_PATTERNS + DESTRUCTIVE_SQL_PATTERNS:
            if regex.search(content):
                errors.append(f"{path}: {msg}")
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
