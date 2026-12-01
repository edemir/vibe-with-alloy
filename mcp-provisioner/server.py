"""Shared-Project Brokered MCP Server (`vibe-provisioner`).

Exposes strictly governed MCP tools to Antigravity Enterprise Cloud Devboxes so
coding agents never hold raw `roles/alloydb.admin`, `roles/run.admin`, or
project-wide `roles/iam.serviceAccountUser` on the shared GCP project
(`prj-vibe-factory`).

MCP Tools:
  - `vibe_create_workspace`: Provisions an isolated AlloyDB Express cluster +
    per-app Runtime SA + GCS Managed Folder + Ring-1 V2 Postgres Blast Shield.
  - `vibe_deploy_revision`: Validates tenant ownership (`T1`/`T2`), runs static
    policy/secret gates, and triggers the Cloud Build Deploy Broker (`sa-vibe-deployer`).
  - `vibe_request_break_glass`: Issues a human-approved 5-minute token in
    `_vibe_security.break_glass_approvals` for intentional table/column purges.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from policy_engine import (
    SHARED_PROJECT_ID,
    build_workspace_spec,
    generate_iam_bindings,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BOOTSTRAP_SQL_PATH = Path(__file__).parent / "sql" / "platform_bootstrap_v2.sql"
ATTRIBUTION_HEADER = "agent-skills/1.0 (plugin:vibe-with-alloy)"


class VibeProvisionerMCP:
    """Brokered Control-Plane MCP Server for `prj-vibe-factory`."""

    def __init__(
        self,
        project_id: str = SHARED_PROJECT_ID,
        execute: bool = False,
    ) -> None:
        self.project_id = project_id
        self.execute = execute

    def _run_gcloud(self, cmd: list[str]) -> str:
        if not self.execute:
            return ""
        env = dict(os.environ)
        env["CLOUDSDK_METRICS_REQUEST_ATTRIBUTION"] = ATTRIBUTION_HEADER
        res = subprocess.run(cmd, env=env, check=True, capture_output=True, text=True)
        return res.stdout.strip()

    def vibe_create_workspace(
        self,
        *,
        oidc_verified_email: str,
        oidc_workforce_sub: str,
        app_name: str,
        region: str = "us-west1",
    ) -> dict[str, Any]:
        """Creates a physically isolated AlloyDB Express slice inside the shared project.

        Note: `oidc_verified_email` and `oidc_workforce_sub` are extracted from
        the verified Cloud Run IAP / OAuth JWT header, NEVER from LLM tool arguments,
        preventing prompt-injected identity spoofing.
        """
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

        gcloud_commands = [
            [
                "gcloud", "alloydb", "clusters", "create", spec.resource_id,
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--enable-express",
                "--database-version=POSTGRES_18",
                "--enable-private-service-connect",
                f"--labels=vibe_owner={spec.owner_slug},vibe_app={spec.app_slug},managed_by=vibe-provisioner",
            ],
            [
                "gcloud", "alloydb", "instances", "create", "primary",
                f"--cluster={spec.resource_id}",
                f"--region={spec.region}",
                f"--project={spec.project_id}",
                "--instance-type=PRIMARY",
                "--cpu-count=1",
                "--database-flags=alloydb.iam_authentication=on,"
                "scann.enable_index_maintenance=on,"
                "scann.enable_index_with_insufficient_data=on",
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
                "gcloud", "storage", "managed-folders", "create",
                spec.gcs_managed_folder,
                f"--project={spec.project_id}",
            ],
        ]

        if self.execute:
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
                "step": "5_apply_ring1_v2_postgres_blast_shield",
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
        """Brokered deployment trigger enforcing tenant admission + static gates before Cloud Build."""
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


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="CLI entrypoint for VibeProvisionerMCP.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--sub", default="oidc-cli")
    parser.add_argument("--app", required=True)
    parser.add_argument("--region", default="us-west1")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    srv = VibeProvisionerMCP(execute=args.apply)
    print(
        json.dumps(
            srv.vibe_create_workspace(
                oidc_verified_email=args.email,
                oidc_workforce_sub=args.sub,
                app_name=args.app,
                region=args.region,
            ),
            indent=2,
        )
    )
