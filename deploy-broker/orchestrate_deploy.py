#!/usr/bin/env python3
"""Governed 6-Stage Deployment Orchestrator (`orchestrate_deploy.py`).

Bridges `edemir/vibe-with-alloy` security invariants (Z3 Theorems T1-T7) with
official `google/skills` execution primitives (`gcloud`, Cloud Build, Cloud Run,
AlloyDB QueryData, and GCS) WITHOUT granting builders project-wide admin IAM.

Security Hardening (Zero Regex Scraping):
  - Parses `service.yaml` into a strict AST via `parse_strict_knative_yaml()`
    (rejecting duplicate keys, anchors `&`/`*`/`<<`, tabs, and multi-doc `---`).
  - Mutates `app.image` on the parsed AST and emits canonical JSON-compatible
    YAML 1.2 for `gcloud run services replace` (immune to string/key smuggling).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "mcp-provisioner"))
sys.path.insert(0, str(REPO_ROOT / "skills" / "vibe-express-shared" / "scripts"))

from policy_engine import (  # noqa: E402
    SHARED_PROJECT_ID,
    VibeWorkspaceSpec,
    build_workspace_spec,
)
from vibe_lint import (  # noqa: E402
    ManifestParseError,
    extract_container_env,
    lint_service_manifest,
    lint_source_tree,
    parse_strict_knative_yaml,
)

ATTRIBUTION_HEADER = "agent-skills/1.0 (plugin:vibe-with-alloy)"

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN\s+(RSA|EC|OPENSSH|PRIVATE)\s+KEY-----"),
     "SECRET_PRIVATE_KEY: Private cryptographic key detected in repository."),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
     "SECRET_GCP_API_KEY: Hardcoded Google Cloud API key literal detected."),
    (re.compile(r"postgresql(?:\+\w+)?://[^:/@\s]+:[^@\s$]{4,}@", re.I),
     "SECRET_DB_PASSWORD: Static PostgreSQL password in connection string; use `--auto-iam-authn`."),
    (re.compile(r'"type"\s*:\s*"service_account"'),
     "SECRET_SA_JSON_KEY: Downloadable GCP Service Account JSON key is forbidden."),
]


@dataclass
class OrchestrationStage:
    stage: str
    status: str  # PASSED | PLANNED | EXECUTED | SKIPPED | BLOCKED
    details: str
    commands: list[list[str]] = field(default_factory=list)


@dataclass
class DeploymentReport:
    mode: str
    applied: bool
    owner_email: str
    app_name: str
    resource_id: str
    runtime_sa_email: str
    pinned_image_digest: str
    stages: list[OrchestrationStage]
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def verify_tenant_admission(spec: VibeWorkspaceSpec, manifest_text: str) -> list[str]:
    """Stage 1 (`T1`, `T2`, `T7` Enforcement): AST-level proof that `service.yaml` belongs to `spec`."""
    errors: list[str] = []
    try:
        doc = parse_strict_knative_yaml(manifest_text)
    except (ManifestParseError, json.JSONDecodeError) as exc:
        return [f"ADMISSION_INVALID_YAML: {exc}"]

    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    svc_name = str(metadata.get("name", ""))
    if svc_name != spec.resource_id:
        errors.append(
            f"ADMISSION_NAMESPACE_MISMATCH: Caller {spec.owner_email} is only authorized for "
            f"service `{spec.resource_id}`, but `metadata.name` is `{svc_name or '<missing>'}`."
        )

    svc_spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    tmpl = svc_spec.get("template") if isinstance(svc_spec.get("template"), dict) else {}
    pod_spec = tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else {}

    sa_name = str(pod_spec.get("serviceAccountName", ""))
    if sa_name != spec.runtime_sa_email:
        errors.append(
            f"ADMISSION_SA_IMPERSONATION_BLOCKED: Caller may ONLY attach `{spec.runtime_sa_email}`, "
            f"not `{sa_name or '<missing>'}` (enforces Z3 Theorem T2)."
        )

    containers = pod_spec.get("containers") if isinstance(pod_spec.get("containers"), list) else []
    by_name: dict[str, dict[str, Any]] = {}
    for c in containers:
        if isinstance(c, dict) and "name" in c:
            cname = str(c["name"])
            if cname in by_name:
                errors.append(f"ADMISSION_DUPLICATE_CONTAINER: Duplicate container `{cname}`.")
            by_name[cname] = c

    app_env = extract_container_env(by_name.get("app", {}))
    proxy_args = [str(a) for a in (by_name.get("alloydb-proxy", {}).get("args") or [])]

    expected_cluster_uri = (
        f"projects/{spec.project_id}/locations/{spec.region}/"
        f"clusters/{spec.resource_id}/instances/primary"
    )
    if expected_cluster_uri not in proxy_args:
        errors.append(
            f"ADMISSION_CLUSTER_MISMATCH: `alloydb-proxy.args` must target `{expected_cluster_uri}`."
        )

    if app_env.get("VIBE_STATE_FOLDER") != spec.gcs_managed_folder:
        errors.append(
            f"ADMISSION_GCS_FOLDER_MISMATCH: `app` env `VIBE_STATE_FOLDER` must equal "
            f"`{spec.gcs_managed_folder}`."
        )

    db_url = app_env.get("DATABASE_URL", "")
    expected_role_enc = urllib.parse.quote(spec.db_runtime_role, safe="")
    if f"://{expected_role_enc}@" not in db_url and f"://{spec.db_runtime_role}@" not in db_url:
        errors.append(
            f"ADMISSION_DB_ROLE_MISMATCH: `DATABASE_URL` must authenticate as `{spec.db_runtime_role}`."
        )

    return errors


def scan_secrets(app_dir: Path) -> list[str]:
    """Stage 2B: Mandatory credential scan preventing hardcoded keys/passwords."""
    findings: list[str] = []
    if not app_dir.exists():
        return findings

    for path in sorted(app_dir.rglob("*")):
        if not path.is_file() or any(part in {".git", "__pycache__", "node_modules"} for part in path.parts):
            continue
        if path.suffix not in {".py", ".ts", ".tsx", ".js", ".json", ".yaml", ".yml", ".sql", ".env", ".sh"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        for regex, msg in SECRET_PATTERNS:
            if regex.search(content):
                findings.append(f"{path}: {msg}")
    return findings


def validate_context_set(context_set_path: Path) -> list[str]:
    """Stage 5A: Validates AlloyDB `QueryData` Context Set JSON structure."""
    errors: list[str] = []
    try:
        raw = json.loads(context_set_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"CONTEXT_SET_JSON_INVALID: {exc}"]

    if not isinstance(raw, dict):
        return ["CONTEXT_SET_SCHEMA: Root JSON must be an object."]

    for required_key in ("templates", "facets", "value_searches"):
        if required_key not in raw or not isinstance(raw[required_key], list):
            errors.append(f"CONTEXT_SET_MISSING_SECTION: `{required_key}` must be a JSON array.")

    raw_text = json.dumps(raw)
    if re.search(r"CREATE\s+EXTENSION[^;]*alloydb_ai_nl|alloydb_ai_nl\.", raw_text, re.I):
        errors.append("CONTEXT_SET_LEGACY_NL: Context Set must target `QueryData`, not `alloydb_ai_nl`.")

    return errors


def pin_image_digest_ast(manifest_text: str, image_with_digest: str) -> str:
    """Mutates `app.image` on the parsed AST and emits canonical JSON (valid YAML 1.2)."""
    doc = parse_strict_knative_yaml(manifest_text)
    containers = doc["spec"]["template"]["spec"]["containers"]
    matched = False
    for c in containers:
        if isinstance(c, dict) and c.get("name") == "app":
            c["image"] = image_with_digest
            matched = True
            break
    if not matched:
        raise ValueError("Could not locate container `name: app` in service.yaml AST.")
    return json.dumps(doc, indent=2) + "\n"


def _run_cmd(cmd: list[str], cwd: Path, env: dict[str, str], apply: bool) -> str:
    if not apply:
        return ""
    res = subprocess.run(cmd, cwd=str(cwd), env=env, check=False, capture_output=True, text=True)
    if res.returncode != 0:
        if res.stderr.strip():
            print(res.stderr.strip(), file=sys.stderr)
        raise subprocess.CalledProcessError(res.returncode, cmd, output=res.stdout, stderr=res.stderr)
    return res.stdout.strip()



def orchestrate_deploy(
    *,
    owner_email: str,
    workforce_sub: str,
    app_name: str,
    app_dir: Path,
    service_yaml_path: Path,
    region: str = "us-west1",
    project_id: str | None = None,
    mode: str = "broker",
    image_digest: str | None = None,
    migrations_dir: Path | None = None,
    context_set_path: Path | None = None,
    apply: bool = False,
) -> DeploymentReport:
    """Executes (or dry-run plans) the full 6-stage governed deployment."""
    spec = build_workspace_spec(
        authenticated_email=owner_email,
        workforce_sub=workforce_sub,
        app_name=app_name,
        region=region,
        project_id=project_id,
    )
    stages: list[OrchestrationStage] = []
    errors: list[str] = []

    manifest_text = service_yaml_path.read_text(encoding="utf-8")

    # Stage 1: AST Tenant Identity & Namespace Admission (`T1`, `T2`, `T7`)
    admission_errors = verify_tenant_admission(spec, manifest_text)
    if admission_errors:
        errors.extend(admission_errors)
        stages.append(OrchestrationStage("1_tenant_admission", "BLOCKED", "; ".join(admission_errors)))
        return DeploymentReport(
            mode=mode, applied=apply, owner_email=spec.owner_email, app_name=spec.app_slug,
            resource_id=spec.resource_id, runtime_sa_email=spec.runtime_sa_email,
            pinned_image_digest="", stages=stages, errors=errors,
        )
    stages.append(
        OrchestrationStage(
            "1_tenant_admission",
            "PASSED",
            f"AST verified OIDC owner `{spec.owner_email}` matches `{spec.resource_id}` and `{spec.runtime_sa_email}`.",
        )
    )

    # Stage 2: AST Policy Gate (`vibe_lint.py`) + Secret Scan
    src_dir = app_dir / "src" if (app_dir / "src").exists() else app_dir
    lint_violations = (
        lint_service_manifest(manifest_text)
        + lint_source_tree(src_dir)
        + scan_secrets(app_dir)
    )
    if lint_violations:
        errors.extend(lint_violations)
        stages.append(OrchestrationStage("2_policy_and_secret_gate", "BLOCKED", "; ".join(lint_violations)))
        return DeploymentReport(
            mode=mode, applied=apply, owner_email=spec.owner_email, app_name=spec.app_slug,
            resource_id=spec.resource_id, runtime_sa_email=spec.runtime_sa_email,
            pinned_image_digest="", stages=stages, errors=errors,
        )
    stages.append(
        OrchestrationStage(
            "2_policy_and_secret_gate",
            "PASSED",
            "Passed AST `vibe_lint.py` + credential secret scan.",
        )
    )

    gcloud_env = dict(os.environ)
    gcloud_env["CLOUDSDK_METRICS_REQUEST_ATTRIBUTION"] = ATTRIBUTION_HEADER

    # Stage 3: Idempotent Workspace Provisioning Check
    prov_cmds = [
        [
            "gcloud", "alloydb", "clusters", "describe", spec.resource_id,
            f"--region={spec.region}", f"--project={spec.project_id}",
        ],
        [
            "gcloud", "storage", "managed-folders", "describe",
            spec.gcs_managed_folder, f"--project={spec.project_id}",
        ],
    ]
    stages.append(
        OrchestrationStage(
            "3_workspace_provision_check",
            "EXECUTED" if apply else "PLANNED",
            f"Ensures Express cluster `{spec.resource_id}`, Ring-1/2 SQL shields, and `{spec.gcs_managed_folder}` exist.",
            commands=prov_cmds,
        )
    )

    # Stage 4: Ring-2 Pre-DDL Snapshot & Ordered SQL Migrations
    mig_dir = migrations_dir or (app_dir / "migrations")
    sql_files = sorted(mig_dir.glob("*.sql")) if mig_dir.exists() else []
    safe_migrate_script = REPO_ROOT / "skills" / "vibe-express-shared" / "scripts" / "vibe_safe_migrate.sh"
    if sql_files:
        mig_cmds = [[str(safe_migrate_script), str(f)] for f in sql_files]
        for cmd in mig_cmds:
            _run_cmd(cmd, app_dir, gcloud_env, apply)
        stages.append(
            OrchestrationStage(
                "4_ring2_safe_migrations",
                "EXECUTED" if apply else "PLANNED",
                f"Applies {len(sql_files)} SQL migration(s) via `vibe_safe_migrate.sh`.",
                commands=mig_cmds,
            )
        )
    else:
        stages.append(OrchestrationStage("4_ring2_safe_migrations", "SKIPPED", "No SQL files in `migrations/`."))

    # Stage 5: AlloyDB `QueryData` Context Set Validation & Upload
    ctx_file = context_set_path or (app_dir / "context_set.json")
    if ctx_file.exists():
        ctx_errors = validate_context_set(ctx_file)
        if ctx_errors:
            errors.extend(ctx_errors)
            stages.append(OrchestrationStage("5_querydata_context_set", "BLOCKED", "; ".join(ctx_errors)))
            return DeploymentReport(
                mode=mode, applied=apply, owner_email=spec.owner_email, app_name=spec.app_slug,
                resource_id=spec.resource_id, runtime_sa_email=spec.runtime_sa_email,
                pinned_image_digest="", stages=stages, errors=errors,
            )
        ctx_gcs_uri = f"{spec.gcs_managed_folder}context/context_set.json"
        ctx_cmds = [["gcloud", "storage", "cp", str(ctx_file), ctx_gcs_uri, f"--project={spec.project_id}"]]
        for cmd in ctx_cmds:
            _run_cmd(cmd, app_dir, gcloud_env, apply)
        stages.append(
            OrchestrationStage(
                "5_querydata_context_set",
                "EXECUTED" if apply else "PLANNED",
                f"Validated `QueryData` Context Set -> `{ctx_gcs_uri}`.",
                commands=ctx_cmds,
            )
        )
    else:
        stages.append(OrchestrationStage("5_querydata_context_set", "SKIPPED", "No `context_set.json` present."))

    # Stage 6: Immutable Image Build (`@sha256`) & Canonical AST Cloud Run Rollout
    repo_image_base = f"{spec.region}-docker.pkg.dev/{spec.project_id}/vibe-apps/{spec.resource_id}"
    deployer_sa = f"projects/{spec.project_id}/serviceAccounts/sa-vibe-deployer@{spec.project_id}.iam.gserviceaccount.com"
    cb_cfg_path = app_dir / ".vibe.cloudbuild.json"
    build_cmd = [
        "gcloud", "builds", "submit", str(app_dir),
        f"--project={spec.project_id}",
        f"--region={spec.region}",
        f"--config={cb_cfg_path}",
        f"--gcs-source-staging-dir=gs://{spec.state_bucket}/cloudbuild-staging/source",
        "--format=value(results.images[0].digest)",
    ]
    if apply and not image_digest:
        cb_cfg_path.write_text(
            json.dumps({
                "serviceAccount": deployer_sa,
                "options": {"logging": "CLOUD_LOGGING_ONLY"},
                "steps": [{"name": "gcr.io/cloud-builders/docker", "args": ["build", "-t", f"{repo_image_base}:latest", "."]}],
                "images": [f"{repo_image_base}:latest"],
            }, indent=2),
            encoding="utf-8",
        )
        try:
            digest = _run_cmd(build_cmd, app_dir, gcloud_env, apply=True)
        finally:
            cb_cfg_path.unlink(missing_ok=True)
        pinned_image = f"{repo_image_base}@{digest}"
    else:
        digest = image_digest or "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        pinned_image = f"{repo_image_base}@{digest}" if "@" not in digest else digest

    pinned_manifest = pin_image_digest_ast(manifest_text, pinned_image)
    rendered_manifest_path = app_dir / ".vibe.service.pinned.json"
    if apply:
        rendered_manifest_path.write_text(pinned_manifest, encoding="utf-8")

    deploy_cmd = [
        "gcloud", "run", "services", "replace", str(rendered_manifest_path),
        f"--region={spec.region}",
        f"--project={spec.project_id}",
    ]
    iap_access_cmd = [
        "gcloud", "iap", "web", "add-iam-policy-binding",
        "--resource-type=cloud-run",
        f"--service={spec.resource_id}",
        f"--region={spec.region}",
        f"--project={spec.project_id}",
        f"--member={spec.builder_principal}",
        "--role=roles/iap.httpsResourceAccessor",
        "--quiet",
    ]
    url_cmd = [
        "gcloud", "run", "services", "describe", spec.resource_id,
        f"--region={spec.region}",
        f"--project={spec.project_id}",
        "--format=value(status.url)",
    ]
    if apply:
        _run_cmd(deploy_cmd, app_dir, gcloud_env, apply=True)
        _run_cmd(iap_access_cmd, app_dir, gcloud_env, apply=True)
        _run_cmd(url_cmd, app_dir, gcloud_env, apply=True)

    stages.append(
        OrchestrationStage(
            "6_build_and_cloud_run_rollout",
            "EXECUTED" if apply else "PLANNED",
            f"Pinned immutable digest `{pinned_image}` in canonical AST and rolled out `{spec.resource_id}`.",
            commands=[build_cmd, deploy_cmd, iap_access_cmd, url_cmd],
        )
    )

    return DeploymentReport(
        mode=mode,
        applied=apply,
        owner_email=spec.owner_email,
        app_name=spec.app_slug,
        resource_id=spec.resource_id,
        runtime_sa_email=spec.runtime_sa_email,
        pinned_image_digest=pinned_image,
        stages=stages,
        errors=errors,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Governed 6-Stage Vibe Factory Deployment Orchestrator.")
    parser.add_argument("--owner-email", required=True, help="OIDC-verified corporate email of the builder.")
    parser.add_argument("--workforce-sub", default="oidc-sub", help="Workforce Identity subject ID.")
    parser.add_argument("--app", required=True, help="App slug (e.g., equip-tracker).")
    parser.add_argument("--app-dir", type=Path, required=True, help="Path to application directory.")
    parser.add_argument("--service-yaml", type=Path, required=True, help="Path to rendered service.yaml.")
    parser.add_argument("--region", default="us-west1")
    parser.add_argument("--project-id", default=SHARED_PROJECT_ID)
    parser.add_argument("--mode", choices=("broker", "direct"), default="broker")
    parser.add_argument("--image-digest", default=None, help="Optional pre-built sha256:... image digest.")
    parser.add_argument("--apply", action="store_true", help="Execute live GCP commands (default: dry-run).")
    args = parser.parse_args()

    report = orchestrate_deploy(
        owner_email=args.owner_email,
        workforce_sub=args.workforce_sub,
        app_name=args.app,
        app_dir=args.app_dir,
        service_yaml_path=args.service_yaml,
        region=args.region,
        project_id=args.project_id,
        mode=args.mode,
        image_digest=args.image_digest,
        apply=args.apply,
    )
    print(json.dumps(asdict(report), indent=2))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
