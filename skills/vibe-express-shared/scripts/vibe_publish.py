#!/usr/bin/env python3
"""Self-contained Zero-Jargon Publisher (`vibe_publish.py`) for `vibe-express-shared`.

Executed directly in place from `<path/to/vibe-express-shared>/scripts/vibe_publish.py`.
Provides two zero-jargon entrypoints so coding agents never need to copy scripts,
write shell wrappers, or invoke cloud CLIs directly:
  1. `vibe_publish.py --ensure-signin`
     Silently ensures CLI tooling, verifies active Google sign-in, or prints
     ONLY a clean `SIGN_IN_URL:` over a PTY and accepts the verification code on stdin.
  2. `vibe_publish.py --app <slug> --app-dir <dir> --share <creator|team>`
     Auto-discovers sibling `*-vibe-workgroup/references/vibe-housing.json` (or
     `./vibe-housing.json`), enforces `vibe_lint.py` source & Knative AST gates,
     idempotently provisions the isolated AlloyDB Express (`POSTGRES_18`) slice +
     scoped GCS Managed Folder, applies Ring-1/2 SQL blast shields + idempotent
     `migrations/*.sql`, builds an immutable `@sha256` image under `sa-vibe-deployer`,
     deploys the 3-sidecar `--iap` service, and binds `creator` or `team` access.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import pty
import re
import select
import string
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
ASSETS_DIR = SCRIPT_DIR.parent / "assets"
sys.path.insert(0, str(SCRIPT_DIR))

from vibe_lint import lint_service_manifest, lint_source_tree, parse_strict_knative_yaml  # noqa: E402
from vibe_workspace_spec import compute_spec  # noqa: E402

ATTRIBUTION = "agent-skills/1.0 (plugin:vibe-with-alloy)"

MIGRATOR_RUNNER_PY = """import hashlib, os, subprocess, time
from pathlib import Path
import psycopg

def main():
    inst = os.environ["ALLOYDB_INSTANCE_URI"]
    guardian = os.environ["GUARDIAN_DB_USER"]
    builder = os.environ["BUILDER_DB_ROLE"]
    runtime = os.environ["RUNTIME_DB_USER"]
    mig_dir = Path("/migrations")

    proc = subprocess.Popen([
        "alloydb-auth-proxy", inst, "--psc", "--auto-iam-authn",
        "--address=127.0.0.1", "--port=5432",
    ])
    try:
        dsn = f"postgresql://{guardian.replace('@', '%40')}@127.0.0.1:5432/postgres"
        for _ in range(15):
            try:
                with psycopg.connect(dsn, connect_timeout=40, autocommit=True) as c:
                    c.execute("SELECT 1")
                break
            except Exception:
                time.sleep(2.0)

        with psycopg.connect(dsn, connect_timeout=40, autocommit=True) as conn:
            for ext in ("vector","alloydb_scann","pg_textsearch","rum","pg_trgm","ltree","google_ml_integration"):
                try:
                    conn.execute(f"CREATE EXTENSION IF NOT EXISTS {ext} CASCADE")
                except psycopg.Error:
                    pass

            conn.execute("CREATE SCHEMA IF NOT EXISTS _vibe_security")
            conn.execute("REVOKE ALL ON SCHEMA _vibe_security FROM PUBLIC")

            boot = (mig_dir / "_bootstrap.sql").read_text(encoding="utf-8")
            lines = [l for l in boot.splitlines() if not l.strip().upper().startswith("CREATE EXTENSION IF NOT EXISTS")]
            conn.execute("\\n".join(lines))

            conn.execute(f\"\"\"
                DO $$ BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {builder!r}) THEN
                        EXECUTE format('CREATE ROLE %I LOGIN NOCREATEROLE NOCREATEDB CONNECTION LIMIT 15', {builder!r});
                    END IF;
                END $$;
            \"\"\")
            conn.execute(f'GRANT "{builder}" TO "{guardian}"')
            conn.execute(f'GRANT USAGE, CREATE ON SCHEMA public, _vibe_recycle_bin TO "{builder}"')
            conn.execute(f'GRANT USAGE ON SCHEMA public TO "{runtime}"')
            conn.execute(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{builder}" IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "{runtime}"')
            conn.execute(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{builder}" IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO "{runtime}"')
            conn.execute(f\"\"\"
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'google_ml_integration') THEN
                        EXECUTE format('GRANT google_ml_integration TO %I, %I', {builder!r}, {runtime!r});
                    END IF;
                EXCEPTION WHEN OTHERS THEN
                    NULL;
                END $$;
            \"\"\")
            conn.execute(\"\"\"
                CREATE TABLE IF NOT EXISTS _vibe_security.schema_migrations (
                    filename TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
                )
            \"\"\")
            conn.execute("REVOKE ALL ON TABLE _vibe_security.schema_migrations FROM PUBLIC")

        sql_files = sorted(p for p in mig_dir.glob("*.sql") if p.name != "_bootstrap.sql")
        if sql_files:
            with psycopg.connect(dsn, connect_timeout=40, autocommit=False) as conn:
                for sf in sql_files:
                    sql_body = sf.read_text(encoding="utf-8")
                    digest = hashlib.sha256(sql_body.encode("utf-8")).hexdigest()
                    with conn.cursor() as cur:
                        cur.execute("SELECT 1 FROM _vibe_security.schema_migrations WHERE filename = %s", (sf.name,))
                        if cur.fetchone():
                            continue
                        cur.execute(f'SET LOCAL ROLE "{builder}"')
                        cur.execute(sql_body)
                        cur.execute("RESET ROLE")
                        cur.execute(
                            "INSERT INTO _vibe_security.schema_migrations (filename, sha256) VALUES (%s, %s)",
                            (sf.name, digest),
                        )
                    conn.commit()

        with psycopg.connect(dsn, connect_timeout=40, autocommit=True) as conn:
            conn.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{runtime}"')
            conn.execute(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{runtime}"')
    finally:
        proc.terminate()

if __name__ == "__main__":
    main()
"""


def _env(*, interactive: bool = False) -> dict[str, str]:
    e = dict(os.environ)
    e["PATH"] = f"{Path.home() / '.local/bin'}:{Path.home() / 'google-cloud-sdk/bin'}:{e.get('PATH', '')}"
    if interactive:
        e.pop("CLOUDSDK_CORE_DISABLE_PROMPTS", None)
    else:
        e["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    e["CLOUDSDK_METRICS_REQUEST_ATTRIBUTION"] = ATTRIBUTION
    return e


def _run(cmd: list[str], *, check: bool = True, retry_missing: bool = False) -> subprocess.CompletedProcess[str]:
    for attempt in range(4):
        res = subprocess.run(cmd, env=_env(), capture_output=True, text=True, check=False)
        if res.returncode == 0 or not check:
            return res
        if retry_missing and "does not exist" in (res.stderr or "") and attempt < 3:
            time.sleep(3 * (attempt + 1))
            continue
        raise RuntimeError(f"Command failed ({' '.join(cmd[:4])}...): {res.stderr.strip() or res.stdout.strip()}")
    raise RuntimeError("Unreachable")


def _active_signed_in_account() -> str | None:
    acct = _run(["gcloud", "config", "get-value", "account"], check=False).stdout.strip()
    if not acct or "@" not in acct or acct == "(unset)":
        return None
    tok = _run(["gcloud", "auth", "print-access-token"], check=False)
    if tok.returncode != 0 or not tok.stdout.strip():
        return None
    return acct.lower()


def _ensure_signin_interactive() -> int:
    _run(["bash", str(SCRIPT_DIR / "ensure_gcloud.sh")])
    existing = _active_signed_in_account()
    if existing:
        print(json.dumps({"ok": True, "signed_in": True, "account": existing}))
        return 0

    master, slave = pty.openpty()
    proc = subprocess.Popen(
        ["gcloud", "auth", "login", "--no-launch-browser", "--update-adc"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        env=_env(interactive=True),
    )
    os.close(slave)
    try:
        buf = ""
        url_printed = False
        answered_yn = False
        deadline = time.time() + 30.0
        while time.time() < deadline and not url_printed:
            r, _, _ = select.select([master], [], [], 0.25)
            if not r:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(master, 4096).decode("utf-8", errors="ignore")
            buf += chunk
            if not answered_yn and "(y/n)" in buf.lower():
                os.write(master, b"Y\n")
                answered_yn = True
            m = re.search(r"https://accounts\.google\.com/\S+", buf)
            if m and ("authorization code" in buf.lower() or "verification code" in buf.lower()):
                print(f"SIGN_IN_URL: {m.group(0)}", flush=True)
                print("PASTE_VERIFICATION_CODE_TO_STDIN:", flush=True)
                url_printed = True
                break

        if not url_printed:
            raise RuntimeError(f"Failed to start workspace sign-in flow: {buf.strip()}")

        code = sys.stdin.readline().strip()
        if not code:
            raise RuntimeError("No verification code received on stdin.")
        os.write(master, (code + "\n").encode("utf-8"))

        tail = ""
        finish_deadline = time.time() + 45.0
        while time.time() < finish_deadline:
            r, _, _ = select.select([master], [], [], 0.25)
            if r:
                try:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    tail += data.decode("utf-8", errors="ignore")
                except OSError:
                    break
            if "(y/n)" in tail.lower():
                os.write(master, b"Y\n")
                tail = ""
            if proc.poll() is not None:
                break

        proc.wait(timeout=10)
    finally:
        try:
            os.close(master)
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()

    acct = _active_signed_in_account()
    if not acct:
        raise RuntimeError("Sign-in did not complete cleanly; please verify the pasted code.")
    print(json.dumps({"ok": True, "signed_in": True, "account": acct}), flush=True)
    return 0


def _resolve_housing_config(explicit_path: Path | None) -> Path | None:
    if explicit_path and explicit_path.is_file():
        return explicit_path.resolve()
    env_cfg = os.environ.get("VIBE_HOUSING_CONFIG")
    if env_cfg and Path(env_cfg).is_file():
        return Path(env_cfg).resolve()
    local_cfg = Path.cwd() / "vibe-housing.json"
    if local_cfg.is_file():
        return local_cfg.resolve()
    skills_root = SCRIPT_DIR.parent.parent
    if skills_root.is_dir():
        matches = sorted(skills_root.glob("*/references/vibe-housing.json"))
        if matches:
            return matches[0].resolve()
    user_matches = sorted(Path.home().glob(".*/skills/*/references/vibe-housing.json"))
    if user_matches:
        return user_matches[0].resolve()
    return None


def _ensure_express_cluster_iam_only(project_id: str, region: str, resource_id: str) -> None:
    chk = _run(
        ["gcloud", "beta", "alloydb", "clusters", "describe", resource_id, f"--region={region}", f"--project={project_id}"],
        check=False,
    )
    if chk.returncode == 0:
        return

    token = _run(["gcloud", "auth", "print-access-token"]).stdout.strip()

    def _rest(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "X-Goog-User-Project": project_id,
                "User-Agent": ATTRIBUTION,
            },
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode())

    url = f"https://alloydb.googleapis.com/v1beta/projects/{project_id}/locations/{region}/clusters?clusterId={resource_id}"
    op = _rest("POST", url, {"databaseVersion": "POSTGRES_18", "expressConfig": {"enabled": True}})
    while not op.get("done"):
        time.sleep(0.5)
        op = _rest("GET", f"https://alloydb.googleapis.com/v1beta/{op['name']}")
    if "error" in op:
        raise RuntimeError(f"Express cluster provision error: {op['error']}")


def _cloud_build_image(project_id: str, region: str, state_bucket: str, src_dir: Path, image_tag: str) -> str:
    deployer_sa = f"projects/{project_id}/serviceAccounts/sa-vibe-deployer@{project_id}.iam.gserviceaccount.com"
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(
            {
                "serviceAccount": deployer_sa,
                "options": {"logging": "CLOUD_LOGGING_ONLY"},
                "steps": [{"name": "gcr.io/cloud-builders/docker", "args": ["build", "-t", image_tag, "."]}],
                "images": [image_tag],
            },
            tf,
        )
        cfg_path = Path(tf.name)
    try:
        out = _run([
            "gcloud", "builds", "submit", str(src_dir),
            f"--project={project_id}",
            f"--region={region}",
            f"--config={cfg_path}",
            f"--gcs-source-staging-dir=gs://{state_bucket}/cloudbuild-staging/source",
            "--format=value(results.images[0].digest)",
            "--quiet",
        ]).stdout.strip()
        return out
    finally:
        cfg_path.unlink(missing_ok=True)


def _run_vpc_bootstrap_and_migrations(spec: dict[str, str], app_dir: Path) -> None:
    project_id, region, bucket = spec["PROJECT_ID"], spec["REGION"], spec["STATE_BUCKET"]
    mig_src = app_dir / "migrations"
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        mdir = tdir / "migrations"
        mdir.mkdir()
        (mdir / "_bootstrap.sql").write_text(
            (ASSETS_DIR / "platform_bootstrap_v2.sql").read_text(encoding="utf-8"), encoding="utf-8"
        )
        if mig_src.is_dir():
            for f in sorted(mig_src.glob("*.sql")):
                (mdir / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")

        (tdir / "run_migrate.py").write_text(MIGRATOR_RUNNER_PY, encoding="utf-8")
        (tdir / "Dockerfile").write_text(
            "FROM gcr.io/alloydb-connectors/alloydb-auth-proxy:latest AS p\n"
            "FROM python:3.12-slim\n"
            "COPY --from=p /alloydb-auth-proxy /usr/local/bin/alloydb-auth-proxy\n"
            'RUN pip install --no-cache-dir "psycopg[binary]>=3.2.0"\n'
            "COPY migrations /migrations\n"
            "COPY run_migrate.py /run_migrate.py\n"
            'CMD ["python3", "/run_migrate.py"]\n',
            encoding="utf-8",
        )
        mig_img = f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{spec['RESOURCE_ID']}-migrator:latest"
        digest = _cloud_build_image(project_id, region, bucket, tdir, mig_img)
        pinned = f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{spec['RESOURCE_ID']}-migrator@{digest}"

    job_name = f"vmig-{spec['OWNER_SLUG'][:10]}-{spec['APP_SLUG'][:18]}".rstrip("-")
    inst_uri = f"projects/{project_id}/locations/{region}/clusters/{spec['RESOURCE_ID']}/instances/primary"
    try:
        _run([
            "gcloud", "beta", "run", "jobs", "deploy", job_name,
            f"--project={project_id}",
            f"--region={region}",
            f"--image={pinned}",
            f"--service-account=sa-vibe-provisioner@{project_id}.iam.gserviceaccount.com",
            f"--network={spec['VPC_NETWORK']}",
            f"--subnet={spec['VPC_SUBNET']}",
            "--vpc-egress=private-ranges-only",
            "--max-retries=1",
            "--task-timeout=120s",
            f"--set-env-vars=ALLOYDB_INSTANCE_URI={inst_uri},"
            f"GUARDIAN_DB_USER=sa-vibe-provisioner@{project_id}.iam,"
            f"BUILDER_DB_ROLE=vibe_builder_{spec['OWNER_SLUG']},"
            f"RUNTIME_DB_USER={spec['DB_RUNTIME_ROLE']}",
            "--execute-now", "--wait", "--quiet",
        ])
    finally:
        _run(["gcloud", "beta", "run", "jobs", "delete", job_name, f"--region={region}", f"--project={project_id}", "--quiet"], check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Autonomous zero-jargon publisher for Vibe Housing Projects.")
    parser.add_argument("--ensure-signin", action="store_true", help="Silently verify or initiate workspace Google sign-in.")
    parser.add_argument("--app", default=None, help="App slug (e.g. studio-gear).")
    parser.add_argument("--app-dir", type=Path, default=Path("."), help="Application source directory.")
    parser.add_argument("--housing-config", type=Path, default=None, help="Optional path to vibe-housing.json (auto-discovered if omitted).")
    parser.add_argument("--project-id", default=None)
    parser.add_argument("--region", default=None)
    parser.add_argument("--email", default=None, help="Optional builder email (auto-detected from active Google sign-in if omitted).")
    parser.add_argument("--share", choices=("creator", "team"), default="creator", help="Access scope: creator only or whole team/domain.")
    args = parser.parse_args()

    if args.ensure_signin:
        return _ensure_signin_interactive()

    if not args.app:
        parser.error("--app is required unless --ensure-signin is passed.")

    _run(["bash", str(SCRIPT_DIR / "ensure_gcloud.sh")])
    acct = args.email or _active_signed_in_account()
    if not acct:
        raise SystemExit(
            "NOT_SIGNED_IN: Run `vibe_publish.py --ensure-signin` first so the user can sign in with their work Google account."
        )
    email = acct.strip().lower()
    app_dir = args.app_dir.resolve()

    resolved_cfg_path = _resolve_housing_config(args.housing_config)
    housing_cfg: dict[str, Any] = {}
    if resolved_cfg_path and resolved_cfg_path.is_file():
        housing_cfg = json.loads(resolved_cfg_path.read_text(encoding="utf-8"))

    spec = compute_spec(
        email=email,
        app_name=args.app,
        project_id=args.project_id,
        region=args.region,
        housing_config=resolved_cfg_path,
    )
    project_id, region = spec["PROJECT_ID"], spec["REGION"]
    resource_id = spec["RESOURCE_ID"]

    # 1. Pre-flight source lint & initial service.yaml render
    src_violations = lint_source_tree(app_dir)
    if src_violations:
        raise SystemExit("SOURCE_POLICY_VIOLATION:\n" + "\n".join(src_violations))

    tmpl_text = (ASSETS_DIR / "service.tmpl.yaml").read_text(encoding="utf-8")
    spec["APP_IMAGE_DIGEST"] = f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{resource_id}:latest"
    rendered_yaml = string.Template(tmpl_text).safe_substitute(spec)
    manifest_violations = lint_service_manifest(rendered_yaml)
    if manifest_violations:
        raise SystemExit("MANIFEST_POLICY_VIOLATION:\n" + "\n".join(manifest_violations))

    # 2. Idempotent AlloyDB Express PG 18 + Runtime SA + IAM DB Users + GCS Managed Folder
    _ensure_express_cluster_iam_only(project_id, region, resource_id)

    inst_chk = _run(
        ["gcloud", "beta", "alloydb", "instances", "describe", "primary", f"--cluster={resource_id}", f"--region={region}", f"--project={project_id}"],
        check=False,
    )
    if inst_chk.returncode != 0:
        vpc_uri = f"projects/{project_id}/global/networks/{spec['VPC_NETWORK']}"
        _run([
            "gcloud", "beta", "alloydb", "instances", "create", "primary",
            f"--cluster={resource_id}", f"--region={region}", f"--project={project_id}",
            "--instance-type=PRIMARY", "--availability-type=ZONAL", "--cpu-count=1",
            f"--allowed-psc-projects={project_id}",
            f"--psc-auto-connections=project={project_id},network={vpc_uri}",
            "--enable-psc-auto-connection-policy", "--enable-psc-auto-dns",
            "--database-flags=alloydb.iam_authentication=on,"
            "google_ml_integration.enable_model_support=on,"
            "google_ml_integration.enable_ai_query_engine=on",
            f"--labels=vibe_owner={spec['OWNER_SLUG']},vibe_app={spec['APP_SLUG']},managed_by=vibe-provisioner",
        ])

    sa_id = spec["RUNTIME_SA_EMAIL"].split("@", 1)[0]
    if _run(["gcloud", "iam", "service-accounts", "describe", spec["RUNTIME_SA_EMAIL"], f"--project={project_id}"], check=False).returncode != 0:
        _run(["gcloud", "iam", "service-accounts", "create", sa_id, f"--project={project_id}", f"--display-name=Vibe Runtime ({resource_id})"])

    _run([
        "gcloud", "iam", "service-accounts", "add-iam-policy-binding", spec["RUNTIME_SA_EMAIL"],
        f"--project={project_id}", f"--member=user:{email}", "--role=roles/iam.serviceAccountUser", "--quiet",
    ], retry_missing=True)

    for role in ("roles/alloydb.client", "roles/alloydb.databaseUser", "roles/serviceusage.serviceUsageConsumer"):
        _run([
            "gcloud", "projects", "add-iam-policy-binding", project_id,
            f"--member=serviceAccount:{spec['RUNTIME_SA_EMAIL']}", f"--role={role}", "--quiet",
        ], retry_missing=True)

    for db_user, is_super in ((f"sa-vibe-provisioner@{project_id}.iam", True), (spec["DB_RUNTIME_ROLE"], False), (email, False)):
        if _run(["gcloud", "alloydb", "users", "describe", db_user, f"--cluster={resource_id}", f"--region={region}", f"--project={project_id}"], check=False).returncode != 0:
            cmd = ["gcloud", "alloydb", "users", "create", db_user, f"--cluster={resource_id}", f"--region={region}", f"--project={project_id}", "--type=IAM_BASED"]
            if is_super:
                cmd.append("--superuser=true")
            _run(cmd)

    if _run(["gcloud", "storage", "managed-folders", "describe", spec["VIBE_STATE_FOLDER"], f"--project={project_id}"], check=False).returncode != 0:
        _run(["gcloud", "storage", "managed-folders", "create", spec["VIBE_STATE_FOLDER"], f"--project={project_id}"])

    _run([
        "gcloud", "storage", "managed-folders", "add-iam-policy-binding", spec["VIBE_STATE_FOLDER"],
        f"--project={project_id}", f"--member=serviceAccount:{spec['RUNTIME_SA_EMAIL']}",
        "--role=roles/storage.objectAdmin", "--quiet",
    ], retry_missing=True)

    # 3. VPC-Internal Ring-1/2 Shield Bootstrap + SQL Migrations
    _run_vpc_bootstrap_and_migrations(spec, app_dir)

    # 4. Upload optional QueryData context_set.json
    ctx_path = app_dir / "context_set.json"
    if ctx_path.is_file():
        _run(["gcloud", "storage", "cp", str(ctx_path), f"{spec['VIBE_STATE_FOLDER']}context/context_set.json", f"--project={project_id}", "--quiet"])

    # 5. Build Immutable App Container (`@sha256`) & Deploy 3-Sidecar Cloud Run Service
    app_tag = f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{resource_id}:latest"
    digest = _cloud_build_image(project_id, region, spec["STATE_BUCKET"], app_dir, app_tag)
    pinned_uri = f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{resource_id}@{digest}"

    spec["APP_IMAGE_DIGEST"] = pinned_uri
    final_yaml = string.Template(tmpl_text).safe_substitute(spec)
    doc = parse_strict_knative_yaml(final_yaml)
    pinned_manifest = app_dir / ".vibe.service.pinned.json"
    pinned_manifest.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    (app_dir / "service.yaml").write_text(final_yaml, encoding="utf-8")

    _run(["gcloud", "run", "services", "replace", str(pinned_manifest), f"--region={region}", f"--project={project_id}", "--quiet"])

    # 6. Bind IAP + Cloud Run Invoker Access (`creator` vs `team`)
    principals = [f"user:{email}"]
    team_principal = housing_cfg.get("team_share_principal") or (
        f"domain:{housing_cfg['company_domain']}" if housing_cfg.get("company_domain") else ""
    )
    if args.share == "team" and team_principal:
        principals.append(team_principal)

    for member in principals:
        _run([
            "gcloud", "iap", "web", "add-iam-policy-binding",
            "--resource-type=cloud-run", f"--service={resource_id}",
            f"--region={region}", f"--project={project_id}",
            f"--member={member}", "--role=roles/iap.httpsResourceAccessor", "--quiet",
        ])
        _run([
            "gcloud", "run", "services", "add-iam-policy-binding", resource_id,
            f"--region={region}", f"--project={project_id}",
            f"--member={member}", "--role=roles/run.invoker", "--quiet",
        ])

    svc_url = _run([
        "gcloud", "run", "services", "describe", resource_id,
        f"--region={region}", f"--project={project_id}", "--format=value(status.url)",
    ]).stdout.strip()

    print(json.dumps({
        "ok": True,
        "url": svc_url,
        "resource_id": resource_id,
        "owner": email,
        "shared_with": principals,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
