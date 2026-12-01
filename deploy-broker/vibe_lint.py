#!/usr/bin/env python3
"""Static Security, Connection-Storm, and FinOps Policy Gate (`vibe_lint.py`).

Blocks deployment to `prj-vibe-factory` if any formal safety assumption required
by Theorems 1-7 is violated in `service.yaml` or application source code.

Security Note on YAML Parsing:
  Uses `parse_strict_knative_yaml()` (zero external dependencies) rather than line
  regexes — rejecting YAML anchors/aliases (`&`, `*`, `<<`), multi-document streams
  (`---`), and duplicate mapping keys at any nesting depth so parser-differential
  and key-reordering attacks (`containers[0].name` shadowing `metadata.name`) fail closed.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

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


class ManifestParseError(ValueError):
    """Raised when a Knative manifest uses unsafe YAML features or duplicate keys."""


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx].rstrip()
    return line.rstrip()


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ManifestParseError(f"MANIFEST_DUPLICATE_KEY: Duplicate key {k!r} in JSON/YAML mapping.")
        out[k] = v
    return out


def _parse_scalar(val: str) -> Any:
    val = val.strip()
    if not val:
        return ""
    if val[0] in {"&", "*"}:
        raise ManifestParseError(f"MANIFEST_UNSAFE_YAML: YAML anchors/aliases forbidden ({val!r}).")
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val[0] == '"':
            return json.loads(val)
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        return json.loads(val, object_pairs_hook=_reject_duplicate_json_keys)
    if val.startswith("{") and val.endswith("}"):
        return json.loads(val, object_pairs_hook=_reject_duplicate_json_keys)
    if val in {"true", "True"}:
        return True
    if val in {"false", "False"}:
        return False
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _split_key_val(text: str, line_no: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1] == " ":
                key = text[:idx].strip()
                rest = text[idx + 1 :].strip()
                if key == "<<":
                    raise ManifestParseError(f"MANIFEST_UNSAFE_YAML: Line {line_no} merge key `<<` is forbidden.")
                if (key.startswith('"') and key.endswith('"')) or (key.startswith("'") and key.endswith("'")):
                    key = key[1:-1]
                return key, rest
    raise ManifestParseError(f"MANIFEST_SYNTAX: Line {line_no} invalid mapping entry: {text!r}")


def parse_strict_knative_yaml(manifest_text: str) -> dict[str, Any]:
    """Parses a single-document Knative Service YAML/JSON into an AST dict.

    Enforces:
      - Single document only (rejects `---` / `...` multi-doc smuggling)
      - Zero tabs, zero YAML anchors (`&`), aliases (`*`), or merge keys (`<<:`)
      - Zero duplicate keys in any mapping (`MANIFEST_DUPLICATE_KEY`)
    """
    stripped_whole = manifest_text.lstrip()
    if stripped_whole.startswith("{"):
        parsed = json.loads(stripped_whole, object_pairs_hook=_reject_duplicate_json_keys)
        if not isinstance(parsed, dict):
            raise ManifestParseError("MANIFEST_SYNTAX: Root JSON must be an object.")
        return parsed

    tokens: list[tuple[int, int, str]] = []
    for line_no, raw in enumerate(manifest_text.splitlines(), start=1):
        if "\t" in raw:
            raise ManifestParseError(f"MANIFEST_UNSAFE_YAML: Line {line_no} contains tab indentation.")
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        trimmed = cleaned.lstrip(" ")
        if trimmed in {"---", "..."} or trimmed.startswith("--- "):
            raise ManifestParseError(f"MANIFEST_UNSAFE_YAML: Line {line_no} multi-document `---` is forbidden.")
        indent = len(cleaned) - len(trimmed)
        tokens.append((indent, line_no, trimmed))

    if not tokens:
        raise ManifestParseError("MANIFEST_SYNTAX: Empty service.yaml.")

    pos = 0

    def parse_node(expected_indent: int) -> Any:
        nonlocal pos
        indent, _, text = tokens[pos]
        if indent < expected_indent:
            return {}
        if text.startswith("- ") or text == "-":
            return parse_seq(indent)
        return parse_map(indent)

    def parse_map(map_indent: int) -> dict[str, Any]:
        nonlocal pos
        result: dict[str, Any] = {}
        while pos < len(tokens):
            indent, line_no, text = tokens[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ManifestParseError(f"MANIFEST_SYNTAX: Unexpected indentation at line {line_no}.")
            if text.startswith("- ") or text == "-":
                break
            key, val_str = _split_key_val(text, line_no)
            if key in result:
                raise ManifestParseError(
                    f"MANIFEST_DUPLICATE_KEY: Duplicate YAML key {key!r} at line {line_no}."
                )
            pos += 1
            if val_str == "":
                if pos < len(tokens) and tokens[pos][0] > map_indent:
                    result[key] = parse_node(tokens[pos][0])
                else:
                    result[key] = {}
            else:
                result[key] = _parse_scalar(val_str)
        return result

    def parse_seq(seq_indent: int) -> list[Any]:
        nonlocal pos
        items: list[Any] = []
        while pos < len(tokens):
            indent, line_no, text = tokens[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ManifestParseError(f"MANIFEST_SYNTAX: Unexpected list indentation at line {line_no}.")
            if not (text.startswith("- ") or text == "-"):
                break
            after_dash = text[1:].strip()
            pos += 1
            if after_dash == "":
                if pos < len(tokens) and tokens[pos][0] > seq_indent:
                    items.append(parse_node(tokens[pos][0]))
                else:
                    items.append(None)
            else:
                # Check whether `- key: val` starts an inline item mapping
                try:
                    k, v = _split_key_val(after_dash, line_no)
                    item_map: dict[str, Any] = {}
                    item_indent = seq_indent + 2
                    if v == "":
                        if pos < len(tokens) and tokens[pos][0] > item_indent:
                            item_map[k] = parse_node(tokens[pos][0])
                        else:
                            item_map[k] = {}
                    else:
                        item_map[k] = _parse_scalar(v)
                    if pos < len(tokens) and tokens[pos][0] >= item_indent and not tokens[pos][2].startswith("-"):
                        extra = parse_map(tokens[pos][0])
                        for ek, ev in extra.items():
                            if ek in item_map:
                                raise ManifestParseError(
                                    f"MANIFEST_DUPLICATE_KEY: Duplicate YAML key {ek!r} in list item."
                                )
                            item_map[ek] = ev
                    items.append(item_map)
                except ManifestParseError as exc:
                    if "MANIFEST_DUPLICATE_KEY" in str(exc) or "MANIFEST_UNSAFE_YAML" in str(exc):
                        raise
                    items.append(_parse_scalar(after_dash))
        return items

    doc = parse_map(tokens[0][0])
    if pos != len(tokens):
        raise ManifestParseError(f"MANIFEST_SYNTAX: Trailing unparsed content at line {tokens[pos][1]}.")
    return doc


def extract_container_env(container: dict[str, Any]) -> dict[str, str]:
    env_map: dict[str, str] = {}
    for entry in container.get("env") or []:
        if isinstance(entry, dict) and "name" in entry:
            env_map[str(entry["name"])] = str(entry.get("value", ""))
    return env_map


def lint_service_manifest(manifest_text: str) -> list[str]:
    """Checks Cloud Run service AST against formal connection, IAP, and VPC invariants."""
    errors: list[str] = []
    try:
        doc = parse_strict_knative_yaml(manifest_text)
    except (ManifestParseError, json.JSONDecodeError) as exc:
        return [str(exc)]

    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    svc_annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), dict) else {}
    svc_name = str(metadata.get("name", ""))

    if not svc_name:
        errors.append("MANIFEST_NAME: Missing metadata.name in service.yaml.")
    elif not CANONICAL_NAME_RE.match(svc_name) or "--" in svc_name.split("--", 2)[-1]:
        errors.append(
            f"MANIFEST_NAMESPACE: Service name {svc_name!r} violates canonical "
            "`vibe--<alnum_owner>--<app>` collision-free grammar."
        )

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
    pgb_c = containers_by_name.get("pgbouncer", {})
    prx_c = containers_by_name.get("alloydb-proxy", {})

    app_env = extract_container_env(app_c)
    pgb_env = extract_container_env(pgb_c)

    pool_raw = pgb_env.get("DEFAULT_POOL_SIZE")
    reserve_raw = pgb_env.get("RESERVE_POOL_SIZE", "0")

    if max_scale_raw is None or not pool_raw:
        errors.append("CONN_CAP: Both `maxScale` and PgBouncer `DEFAULT_POOL_SIZE` must be explicitly set.")
    else:
        try:
            max_scale = int(str(max_scale_raw))
            pool_size = int(str(pool_raw))
            reserve_size = int(str(reserve_raw))
            worst_case_conns = max_scale * (pool_size + reserve_size)
            if max_scale < 1 or pool_size < 1 or worst_case_conns > 135:
                errors.append(
                    f"CONN_STORM_OVERFLOW: maxScale({max_scale}) * pool({pool_size}+{reserve_size}) = "
                    f"{worst_case_conns} > 135 runtime role connection limit (Express hard cap = 200)."
                )
        except ValueError:
            errors.append("CONN_CAP: `maxScale` and `DEFAULT_POOL_SIZE` must be integers.")

    db_url = app_env.get("DATABASE_URL", "")
    if "127.0.0.1:6432" not in db_url:
        errors.append("PGBOUNCER_BYPASS: App DATABASE_URL must route through PgBouncer (`127.0.0.1:6432`).")

    ct_m = re.search(r"connect_timeout=(\d+)", db_url)
    if not ct_m or int(ct_m.group(1)) < 35:
        errors.append("COLD_WAKE_TIMEOUT: `connect_timeout` must be >= 35s to survive ~20s Express wake-up.")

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
    if "--psc" not in proxy_args or "--auto-iam-authn" not in proxy_args:
        errors.append("AUTH_PROXY_FLAGS: AlloyDB Auth Proxy `args` requires `--psc` and `--auto-iam-authn`.")

    return errors


SKIP_SOURCE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".next", "dist", "build", ".vibe_kit",
}


def lint_source_tree(src_dir: Path) -> list[str]:
    """Scans source & SQL migrations for pingers and destructive DDL."""
    errors: list[str] = []
    if not src_dir.exists():
        return errors

    for path in sorted(src_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(src_dir).parts)
        if rel_parts & SKIP_SOURCE_DIRS:
            continue
        if path.name in {"vibe_lint.py", "platform_bootstrap_v2.sql"} or path.suffix not in {".py", ".ts", ".tsx", ".js", ".sql"}:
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
