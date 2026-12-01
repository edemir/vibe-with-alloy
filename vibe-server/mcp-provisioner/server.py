"""Shared-Project Brokered MCP Server (`vibe-provisioner`).

Exposes strictly governed MCP & HTTP endpoints to Antigravity Enterprise Cloud
Devboxes so coding agents NEVER hold `roles/alloydb.admin`, `roles/run.admin`,
`cloudbuild.builds.create`, or project-wide `roles/iam.serviceAccountUser` on
`prj-vibe-factory`.

Identity Binding Invariant (Closes Surface 1 — `_OWNER_EMAIL` Spoofing):
  Caller identity (`oidc_verified_email`, `oidc_workforce_sub`) MUST be extracted
  by `extract_verified_iap_identity()` from Google Cloud Run IAP's signed headers
  (`X-Goog-Authenticated-User-Email`, `X-Goog-Authenticated-User-ID`, `X-Goog-IAP-JWT-Assertion`).
  Any request attempting to supply `owner_email` or `_OWNER_EMAIL` in the JSON
  body / tool arguments is rejected (`IDENTITY_SPOOF_ATTEMPT`). Only
  `sa-vibe-provisioner` holds `cloudbuild.builds.create` to inject `_OWNER_EMAIL`
  into `deploy-broker/cloudbuild.vibe.yaml`.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping

from policy_engine import (
    SHARED_PROJECT_ID,
    build_workspace_spec,
    generate_iam_bindings,
    load_housing_config,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BOOTSTRAP_SQL_PATH = Path(__file__).parent / "sql" / "platform_bootstrap_v2.sql"
CLOUDBUILD_BROKER_YAML = REPO_ROOT / "deploy-broker" / "cloudbuild.vibe.yaml"
ATTRIBUTION_HEADER = "agent-skills/1.0 (plugin:vibe-with-alloy)"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_CLIENT_IDENTITY_FIELDS = {
    "owner_email",
    "_owner_email",
    "_OWNER_EMAIL",
    "oidc_verified_email",
    "workforce_sub",
    "_WORKFORCE_SUB",
}


class IdentityBindingError(PermissionError):
    """Raised when IAP headers are missing or a client attempts identity spoofing."""


def extract_verified_iap_identity(
    headers: Mapping[str, str],
    client_payload: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    """Extracts verified caller identity strictly from Cloud Run IAP headers.

    Rejects:
      1. Missing `X-Goog-IAP-JWT-Assertion` or `X-Goog-Authenticated-User-Email`.
      2. Any client payload attempting to pass `owner_email` / `_OWNER_EMAIL`.
    """
    if client_payload:
        spoofed = FORBIDDEN_CLIENT_IDENTITY_FIELDS.intersection(client_payload.keys())
        if spoofed:
            raise IdentityBindingError(
                f"IDENTITY_SPOOF_ATTEMPT: Client payload must NOT supply {sorted(spoofed)}; "
                "identity is bound strictly from signed IAP headers."
            )

    norm_headers = {k.lower(): v for k, v in headers.items()}
    jwt_assertion = norm_headers.get("x-goog-iap-jwt-assertion", "").strip()
    raw_email = norm_headers.get("x-goog-authenticated-user-email", "").strip()
    raw_sub = norm_headers.get("x-goog-authenticated-user-id", "iap-sub").strip()

    if not jwt_assertion or not raw_email:
        raise IdentityBindingError(
            "MISSING_IAP_ASSERTION: Request must arrive through Cloud Run `--iap` "
            "with `X-Goog-IAP-JWT-Assertion` and `X-Goog-Authenticated-User-Email`."
        )

    email = raw_email.split(":", 1)[-1].strip().lower()
    sub = raw_sub.split(":", 1)[-1].strip()
    if "@" not in email:
        raise IdentityBindingError(f"INVALID_IAP_EMAIL: Malformed IAP header {raw_email!r}.")
    return email, sub


class VibeProvisionerMCP:
    """Brokered Control-Plane MCP Server for `prj-vibe-factory`."""

    def __init__(
        self,
        project_id: str | None = None,
        execute: bool = False,
    ) -> None:
        self.project_id = project_id or load_housing_config().get("project_id") or SHARED_PROJECT_ID
        self.execute = execute

    def _run_gcloud(self, cmd: list[str]) -> str:
        if not self.execute:
            return ""
        import time
        env = dict(os.environ)
        env["CLOUDSDK_METRICS_REQUEST_ATTRIBUTION"] = ATTRIBUTION_HEADER
        env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
        last_exc: subprocess.CalledProcessError | None = None
        for attempt in range(4):
            res = subprocess.run(cmd, env=env, check=False, capture_output=True, text=True)
            if res.returncode == 0:
                return res.stdout.strip()
            last_exc = subprocess.CalledProcessError(res.returncode, cmd, output=res.stdout, stderr=res.stderr)
            if "does not exist" in (res.stderr or "") and attempt < 3:
                time.sleep(3 * (attempt + 1))
                continue
            raise last_exc
        assert last_exc is not None
        raise last_exc

    def _create_iam_only_express_cluster(self, project_id: str, region: str, cluster_id: str) -> None:
        """Creates an IAM-only AlloyDB Express PG 18 cluster via v1beta REST (zero initialUser password)."""
        if not self.execute:
            return
        import time
        import urllib.request
        token = self._run_gcloud(["gcloud", "auth", "print-access-token"])

        def _req(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
            req = urllib.request.Request(
                url,
                data=json.dumps(body).encode() if body is not None else None,
                method=method,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-Goog-User-Project": project_id,
                    "User-Agent": ATTRIBUTION_HEADER,
                },
            )
            with urllib.request.urlopen(req) as resp:
                return json.loads(resp.read().decode())

        url = f"https://alloydb.googleapis.com/v1beta/projects/{project_id}/locations/{region}/clusters?clusterId={cluster_id}"
        op = _req("POST", url, {"databaseVersion": "POSTGRES_18", "expressConfig": {"enabled": True}})
        while not op.get("done"):
            time.sleep(0.5)
            op = _req("GET", f"https://alloydb.googleapis.com/v1beta/{op['name']}")
        if "error" in op:
            raise RuntimeError(f"AlloyDB Express cluster creation failed: {op['error']}")

    def handle_iap_deploy_request(
        self,
        *,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Server-side HTTP/MCP handler binding IAP JWT identity to Cloud Build Broker.

        Verifies:
          1. Identity comes solely from signed IAP headers (`extract_verified_iap_identity`).
          2. Staged source tarball URI resides strictly inside the caller's own
             GCS Managed Folder (`gs://vibe-factory-state/tenants/<owner>/<app>/staging/`).
          3. Submits `cloudbuild.vibe.yaml` as `sa-vibe-provisioner`, injecting the
             server-verified `_OWNER_EMAIL` so builders never hold `cloudbuild.builds.create`.
        """
        verified_email, verified_sub = extract_verified_iap_identity(headers, payload)
        req_project = str(payload.get("project_id", self.project_id)).strip()
        if req_project != self.project_id:
            raise IdentityBindingError(
                f"HOUSING_PROJECT_MISMATCH: Provisioner serves `{self.project_id}`, got `{req_project}`."
            )
        app_name = str(payload.get("app_name", ""))
        region = str(payload.get("region", "us-west1"))
        bundle_gcs_uri = str(payload.get("bundle_gcs_uri", ""))
        bundle_sha256 = str(payload.get("bundle_sha256", "")).lower()

        spec = build_workspace_spec(
            authenticated_email=verified_email,
            workforce_sub=verified_sub,
            app_name=app_name,
            region=region,
            project_id=self.project_id,
        )

        expected_staging_prefix = f"{spec.gcs_managed_folder}staging/"
        if not bundle_gcs_uri.startswith(expected_staging_prefix) or ".." in bundle_gcs_uri:
            raise IdentityBindingError(
                f"STAGING_BUCKET_ESCAPE: `bundle_gcs_uri` must reside under "
                f"`{expected_staging_prefix}`, got `{bundle_gcs_uri}`."
            )
        if not SHA256_RE.match(bundle_sha256):
            raise ValueError("Invalid `bundle_sha256`: expected 64-hex SHA-256 digest.")

        cloud_build_cmd = [
            "gcloud", "builds", "submit", bundle_gcs_uri,
            f"--project={self.project_id}",
            f"--region={spec.region}",
            f"--config={CLOUDBUILD_BROKER_YAML}",
            (
                f"--substitutions=_OWNER_EMAIL={spec.owner_email},"
                f"_WORKFORCE_SUB={verified_sub},"
                f"_APP_SLUG={spec.app_slug},"
                f"_REGION={spec.region},"
                f"_BUNDLE_SHA256={bundle_sha256}"
            ),
        ]
        build_out = self._run_gcloud(cloud_build_cmd)
        return {
            "status": "SUBMITTED" if self.execute else "VERIFIED_BROKER_PLAN",
            "verified_owner": spec.owner_email,
            "resource_id": spec.resource_id,
            "bundle_gcs_uri": bundle_gcs_uri,
            "cloud_build_command": cloud_build_cmd,
            "build_output": build_out,
        }

    def vibe_create_workspace(
        self,
        *,
        oidc_verified_email: str,
        oidc_workforce_sub: str,
        app_name: str,
        region: str = "us-west1",
    ) -> dict[str, Any]:
        """Creates a physically isolated AlloyDB Express slice inside the shared project."""
        spec = build_workspace_spec(
            authenticated_email=oidc_verified_email,
            workforce_sub=oidc_workforce_sub,
            app_name=app_name,
            region=region,
            project_id=self.project_id,
        )
        iam_plan = generate_iam_bindings(spec)

        cluster_uri = (
            f"projects/{spec.project_id}/locations/{spec.region}/"
            f"clusters/{spec.resource_id}/instances/primary"
        )

        vpc_uri = f"projects/{spec.project_id}/global/networks/{spec.vpc_network}"
        gcloud_commands = [
            [
                "gcloud", "beta", "alloydb", "instances", "create", "primary",
                f"--cluster={spec.resource_id}",
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--instance-type=PRIMARY",
                "--availability-type=ZONAL",
                "--cpu-count=1",
                f"--allowed-psc-projects={spec.project_id}",
                f"--psc-auto-connections=project={spec.project_id},network={vpc_uri}",
                "--enable-psc-auto-connection-policy",
                "--enable-psc-auto-dns",
                "--database-flags=alloydb.iam_authentication=on,"
                "google_ml_integration.enable_model_support=on,"
                "google_ml_integration.enable_ai_query_engine=on",
                f"--labels=vibe_owner={spec.owner_slug},vibe_app={spec.app_slug},managed_by=vibe-provisioner",
            ],
            [
                "gcloud", "iam", "service-accounts", "create", spec.runtime_sa_id,
                f"--project={spec.project_id}",
                f"--display-name=Vibe Runtime SA ({spec.resource_id})",
            ],
            [
                "gcloud", "iam", "service-accounts", "add-iam-policy-binding",
                spec.runtime_sa_email,
                f"--project={spec.project_id}",
                f"--member={spec.builder_principal}",
                "--role=roles/iam.serviceAccountUser",
            ],
            [
                "gcloud", "projects", "add-iam-policy-binding", spec.project_id,
                f"--member=serviceAccount:{spec.runtime_sa_email}",
                "--role=roles/alloydb.client",
            ],
            [
                "gcloud", "projects", "add-iam-policy-binding", spec.project_id,
                f"--member=serviceAccount:{spec.runtime_sa_email}",
                "--role=roles/alloydb.databaseUser",
            ],
            [
                "gcloud", "projects", "add-iam-policy-binding", spec.project_id,
                f"--member=serviceAccount:{spec.runtime_sa_email}",
                "--role=roles/serviceusage.serviceUsageConsumer",
            ],
            [
                "gcloud", "alloydb", "users", "create",
                f"sa-vibe-provisioner@{spec.project_id}.iam",
                f"--cluster={spec.resource_id}",
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--type=IAM_BASED",
                "--superuser=true",
            ],
            [
                "gcloud", "alloydb", "users", "create", spec.db_runtime_role,
                f"--cluster={spec.resource_id}",
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--type=IAM_BASED",
            ],
            [
                "gcloud", "alloydb", "users", "create", spec.owner_email,
                f"--cluster={spec.resource_id}",
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--type=IAM_BASED",
            ],
            [
                "gcloud", "storage", "managed-folders", "create",
                spec.gcs_managed_folder,
                f"--project={spec.project_id}",
            ],
        ]

        if self.execute:
            self._create_iam_only_express_cluster(spec.project_id, spec.region, spec.resource_id)
            for cmd in gcloud_commands:
                self._run_gcloud(cmd)

        provisioning_steps = [
            {
                "step": "1_create_express_cluster",
                "api": "alloydb.googleapis.com/v1beta/clusters.create",
                "params": {
                    "clusterId": spec.resource_id,
                    "express": True,
                    "databaseVersion": "POSTGRES_18",
                    "pscConfig": {"pscEnabled": True},
                    "labels": iam_plan["resource_labels"],
                },
            },
            {
                "step": "2_create_express_primary_instance",
                "api": "alloydb.googleapis.com/v1beta/instances.create",
                "params": {
                    "instanceId": "primary",
                    "machineConfig": {"cpuCount": 1},
                    "databaseFlags": {
                        "alloydb.iam_authentication": "on",
                        "scann.enable_index_maintenance": "on",
                        "scann.enable_index_with_insufficient_data": "on",
                    },
                },
            },
            {
                "step": "3_bind_immutable_resource_tags",
                "api": "cloudresourcemanager.googleapis.com/v3/tagBindings.create",
                "tags": iam_plan["resource_tags"],
            },
            {
                "step": "4_create_per_app_runtime_sa_and_scoped_iam",
                "service_account": spec.runtime_sa_email,
                "iam_bindings": iam_plan,
            },
            {
                "step": "5_apply_ring1_and_ring2_postgres_blast_shields",
                "executor_role": "platform_guardian (alloydbsuperuser)",
                "sql_file": str(BOOTSTRAP_SQL_PATH),
                "role_quotas": {
                    spec.db_builder_role: {"connection_limit": 15, "ddl_allowed": True},
                    spec.db_runtime_role: {"connection_limit": 135, "ddl_allowed": False},
                },
            },
        ]

        return {
            "status": "APPLIED" if self.execute else "PROVISIONED",
            "workspace": asdict(spec),
            "alloydb_instance_uri": cluster_uri,
            "devbox_proxy_command": (
                f"alloydb-auth-proxy {cluster_uri} "
                "--psc --auto-iam-authn --address=127.0.0.1 --port=5432"
            ),
            "devbox_database_url": (
                f"postgresql://{spec.db_builder_role}@127.0.0.1:5432/postgres"
                "?connect_timeout=35"
            ),
            "gcloud_execution_commands": gcloud_commands,
            "provisioning_audit_plan": provisioning_steps,
        }

    def vibe_deploy_revision(
        self,
        *,
        oidc_verified_email: str,
        oidc_workforce_sub: str,
        app_name: str,
        app_dir: Path,
        service_yaml_path: Path,
        region: str = "us-west1",
    ) -> dict[str, Any]:
        """Brokered deployment validator enforcing AST tenant admission + static gates."""
        deploy_broker_dir = REPO_ROOT / "deploy-broker"
        if str(deploy_broker_dir) not in sys.path:
            sys.path.insert(0, str(deploy_broker_dir))
        from orchestrate_deploy import orchestrate_deploy  # noqa: E402

        report = orchestrate_deploy(
            owner_email=oidc_verified_email,
            workforce_sub=oidc_workforce_sub,
            app_name=app_name,
            app_dir=app_dir,
            service_yaml_path=service_yaml_path,
            region=region,
            project_id=self.project_id,
            mode="broker",
            apply=self.execute,
        )
        return {
            "status": "DEPLOYED" if (report.ok and self.execute) else ("READY" if report.ok else "BLOCKED"),
            "report": asdict(report),
        }

    def vibe_request_break_glass(
        self,
        *,
        oidc_verified_email: str,
        app_name: str,
        object_identity: str,
        ticket_ref: str,
        ttl_minutes: int = 5,
    ) -> dict[str, Any]:
        """Generates a superuser-executed one-time break-glass SQL statement (never user GUC)."""
        if ttl_minutes < 1 or ttl_minutes > 15:
            raise ValueError("Break-glass TTL must be between 1 and 15 minutes.")
        spec = build_workspace_spec(
            authenticated_email=oidc_verified_email,
            workforce_sub="break-glass",
            app_name=app_name,
            project_id=self.project_id,
        )
        return {
            "status": "PENDING_SUPERUSER_APPROVAL",
            "cluster_id": spec.resource_id,
            "executor_role": "platform_guardian (alloydbsuperuser)",
            "parameterized_sql": (
                "INSERT INTO _vibe_security.break_glass_approvals "
                "(object_identity, approved_by, ticket_ref, expires_at) "
                "VALUES ($1, $2, $3, clock_timestamp() + ($4 || ' minutes')::interval) "
                "ON CONFLICT (object_identity) DO UPDATE "
                "SET approved_by = EXCLUDED.approved_by, ticket_ref = EXCLUDED.ticket_ref, "
                "expires_at = EXCLUDED.expires_at;"
            ),
            "params": [object_identity, spec.owner_email, ticket_ref, str(ttl_minutes)],
        }
