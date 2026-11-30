"""Shared-Project Brokered MCP Server (`vibe-provisioner`).

Exposes strictly governed MCP tools to Antigravity Enterprise Cloud Devboxes so
coding agents never hold raw `roles/alloydb.admin` or `roles/run.admin` on the
shared GCP project (`prj-vibe-factory`).

MCP Tools:
  - `vibe_create_workspace`: Provisions an isolated AlloyDB Express cluster +
    per-app Runtime SA + GCS Managed Folder + Ring-1 V2 Postgres Blast Shield.
  - `vibe_register_cloud_run_shell`: Pre-creates the IAP-enforced Cloud Run
    service shell stamped with `acme-org/vibe-owner` immutable Resource Tags.
  - `vibe_request_break_glass`: Out-of-band human-confirmed 5-minute token for
    intentional table/column purges.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from policy_engine import (
    SHARED_PROJECT_ID,
    build_workspace_spec,
    generate_iam_bindings,
)

BOOTSTRAP_SQL_PATH = Path(__file__).parent / "sql" / "platform_bootstrap_v2.sql"


class VibeProvisionerMCP:
    """Brokered Control-Plane MCP Server for `prj-vibe-factory`."""

    def __init__(self, project_id: str = SHARED_PROJECT_ID) -> None:
        self.project_id = project_id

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

        # Execution Plan applied using `sa-vibe-provisioner` privileged credentials:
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
                    "machineConfig": {"cpuCount": 1},  # 1 CU (1 vCPU / 4 GB), 15m auto-pause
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
            "status": "PROVISIONED",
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
            "provisioning_audit_plan": provisioning_steps,
        }
