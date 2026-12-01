#!/usr/bin/env python3
"""Unit & Adversarial Security Tests for the 6-Stage Deployment Orchestrator (`orchestrate_deploy.py`)
and upgraded `VibeProvisionerMCP` (`server.py`).
"""

from __future__ import annotations

import json
from pathlib import Path
import string
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "deploy-broker"))
sys.path.insert(0, str(REPO_ROOT / "mcp-provisioner"))

from orchestrate_deploy import orchestrate_deploy  # noqa: E402
from policy_engine import build_workspace_spec  # noqa: E402
from server import VibeProvisionerMCP  # noqa: E402

SERVICE_TMPL = REPO_ROOT / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"


def render_valid_manifest(email: str, app_name: str, region: str = "us-west1") -> str:
    spec = build_workspace_spec(email, "sub-test", app_name, region=region)
    return string.Template(SERVICE_TMPL.read_text(encoding="utf-8")).safe_substitute(
        RESOURCE_ID=spec.resource_id,
        OWNER_SLUG=spec.owner_slug,
        APP_SLUG=spec.app_slug,
        REGION=spec.region,
        RUNTIME_SA_EMAIL=spec.runtime_sa_email,
        APP_IMAGE_DIGEST=f"{region}-docker.pkg.dev/prj-vibe-factory/vibe-apps/{spec.resource_id}:latest",
        DB_RUNTIME_ROLE_URLENC=spec.db_runtime_role.replace("@", "%40"),
    )


class TestDeployOrchestration(unittest.TestCase):
    def test_valid_6_stage_dry_run_with_migrations_and_context_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            (app_dir / "src").mkdir()
            (app_dir / "src" / "main.py").write_text(
                "def _vibe_alive():\n    return {'status': 'ok'}\n", encoding="utf-8"
            )
            (app_dir / "migrations").mkdir()
            (app_dir / "migrations" / "001_init.sql").write_text(
                "CREATE TABLE IF NOT EXISTS items (id UUID PRIMARY KEY DEFAULT uuidv7());\n",
                encoding="utf-8",
            )
            (app_dir / "context_set.json").write_text(
                json.dumps({"templates": [], "facets": [], "value_searches": []}),
                encoding="utf-8",
            )
            svc_path = app_dir / "service.yaml"
            svc_path.write_text(render_valid_manifest("maya.lin@acme.com", "clip-studio"), encoding="utf-8")

            report = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=app_dir,
                service_yaml_path=svc_path,
                mode="broker",
                apply=False,
            )
            self.assertTrue(report.ok, f"Unexpected errors: {report.errors}")
            self.assertEqual(len(report.stages), 6)
            self.assertEqual(report.stages[0].status, "PASSED")
            self.assertEqual(report.stages[1].status, "PASSED")
            self.assertEqual(report.stages[3].status, "PLANNED")
            self.assertEqual(report.stages[4].status, "PLANNED")
            self.assertIn("@sha256:", report.pinned_image_digest)

    def test_cross_tenant_sa_and_namespace_hijack_blocked_at_stage_1(self) -> None:
        """Enforces Z3 Theorems T1 & T2 at the Deploy Broker boundary."""
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            svc_path = app_dir / "service.yaml"
            # Attacker Maya tries to submit Bob's manifest targeting Bob's Runtime SA!
            svc_path.write_text(render_valid_manifest("bob@acme.com", "clip-studio"), encoding="utf-8")

            report = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=app_dir,
                service_yaml_path=svc_path,
                mode="broker",
                apply=False,
            )
            self.assertFalse(report.ok)
            joined = "\n".join(report.errors)
            self.assertIn("ADMISSION_NAMESPACE_MISMATCH", joined)
            self.assertIn("ADMISSION_SA_IMPERSONATION_BLOCKED", joined)
            self.assertIn("ADMISSION_CLUSTER_MISMATCH", joined)
            self.assertIn("ADMISSION_GCS_FOLDER_MISMATCH", joined)
            self.assertEqual(len(report.stages), 1)
            self.assertEqual(report.stages[0].status, "BLOCKED")

    def test_hardcoded_db_password_blocked_at_stage_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            (app_dir / "src").mkdir()
            (app_dir / "src" / "db.py").write_text(
                'DSN = "postgresql://admin:hunter2secret@10.0.0.5:5432/postgres"\n',
                encoding="utf-8",
            )
            svc_path = app_dir / "service.yaml"
            svc_path.write_text(render_valid_manifest("maya.lin@acme.com", "clip-studio"), encoding="utf-8")

            report = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=app_dir,
                service_yaml_path=svc_path,
                mode="broker",
                apply=False,
            )
            self.assertFalse(report.ok)
            self.assertIn("SECRET_DB_PASSWORD", "\n".join(report.errors))
            self.assertEqual(report.stages[-1].stage, "2_policy_and_secret_gate")

    def test_invalid_context_set_blocked_at_stage_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            (app_dir / "context_set.json").write_text(
                json.dumps({"templates": [{"sql": "SELECT alloydb_ai_nl.get_sql('q')"}]}),
                encoding="utf-8",
            )
            svc_path = app_dir / "service.yaml"
            svc_path.write_text(render_valid_manifest("maya.lin@acme.com", "clip-studio"), encoding="utf-8")

            report = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=app_dir,
                service_yaml_path=svc_path,
                mode="broker",
                apply=False,
            )
            self.assertFalse(report.ok)
            joined = "\n".join(report.errors)
            self.assertIn("CONTEXT_SET_MISSING_SECTION", joined)
            self.assertIn("CONTEXT_SET_LEGACY_NL", joined)

    def test_mcp_server_deploy_revision_and_break_glass(self) -> None:
        mcp = VibeProvisionerMCP(execute=False)
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            svc_path = app_dir / "service.yaml"
            svc_path.write_text(render_valid_manifest("maya.lin@acme.com", "clip-studio"), encoding="utf-8")

            dep = mcp.vibe_deploy_revision(
                oidc_verified_email="maya.lin@acme.com",
                oidc_workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=app_dir,
                service_yaml_path=svc_path,
            )
            self.assertEqual(dep["status"], "READY")

            bg = mcp.vibe_request_break_glass(
                oidc_verified_email="maya.lin@acme.com",
                app_name="clip-studio",
                object_identity="_vibe_recycle_bin.old_table",
                ticket_ref="SEC-4421",
                ttl_minutes=5,
            )
            self.assertEqual(bg["status"], "PENDING_SUPERUSER_APPROVAL")
            self.assertIn("_vibe_security.break_glass_approvals", bg["parameterized_sql"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
