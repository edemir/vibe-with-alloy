#!/usr/bin/env python3
"""Unit & Adversarial Security Tests for the 6-Stage Deployment Orchestrator (`orchestrate_deploy.py`),
strict AST YAML parser (`vibe_lint.py`), and IAP-bound `VibeProvisionerMCP` (`server.py`).
"""

from __future__ import annotations

import json
from pathlib import Path
import string
import sys
import tempfile
import unittest

SERVER_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SERVER_ROOT.parent
sys.path.insert(0, str(SERVER_ROOT / "deploy-broker"))
sys.path.insert(0, str(SERVER_ROOT / "mcp-provisioner"))

from orchestrate_deploy import orchestrate_deploy, pin_image_digest_ast  # noqa: E402
from policy_engine import build_workspace_spec  # noqa: E402
from server import IdentityBindingError, VibeProvisionerMCP  # noqa: E402

SERVICE_TMPL = REPO_ROOT / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"


def render_valid_manifest(
    email: str,
    app_name: str,
    region: str = "us-west1",
    project_id: str | None = None,
) -> str:
    spec = build_workspace_spec(email, "sub-test", app_name, region=region, project_id=project_id)
    return string.Template(SERVICE_TMPL.read_text(encoding="utf-8")).safe_substitute(
        PROJECT_ID=spec.project_id,
        STATE_BUCKET=spec.state_bucket,
        VPC_NETWORK=spec.vpc_network,
        VPC_SUBNET=spec.vpc_subnet,
        RESOURCE_ID=spec.resource_id,
        OWNER_SLUG=spec.owner_slug,
        APP_SLUG=spec.app_slug,
        REGION=spec.region,
        RUNTIME_SA_EMAIL=spec.runtime_sa_email,
        APP_IMAGE_DIGEST=f"{region}-docker.pkg.dev/{spec.project_id}/vibe-apps/{spec.resource_id}:latest",
        DB_RUNTIME_ROLE=spec.db_runtime_role,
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
            self.assertIn("@sha256:", report.pinned_image_digest)

            # Verify canonical AST JSON output re-parses cleanly through `orchestrate_deploy`
            pinned_json = pin_image_digest_ast(svc_path.read_text(encoding="utf-8"), report.pinned_image_digest)
            parsed_pinned = json.loads(pinned_json)
            self.assertEqual(
                parsed_pinned["spec"]["template"]["spec"]["containers"][0]["image"],
                report.pinned_image_digest,
            )

    def test_cross_tenant_sa_and_namespace_hijack_blocked_at_stage_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            svc_path = app_dir / "service.yaml"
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

    def test_yaml_key_reordering_and_duplicate_key_smuggling_blocked(self) -> None:
        """Defeats Theorem T7 Exploit #2: `containers[0].name` shadowing `metadata.name` & duplicate keys."""
        maya_spec = build_workspace_spec("maya.lin@acme.com", "sub-maya", "clip-studio")
        bob_spec = build_workspace_spec("bob@acme.com", "sub-bob", "clip-studio")

        # Attack A: Place `spec` (`containers[0].name = maya`) ABOVE `metadata.name = bob`
        reordered_yaml = f"""apiVersion: serving.knative.dev/v1
kind: Service
spec:
  template:
    spec:
      serviceAccountName: "{maya_spec.runtime_sa_email}"
      containers:
        - name: {maya_spec.resource_id}
          image: "img"
metadata:
  name: {bob_spec.resource_id}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "reordered.yaml"
            p.write_text(reordered_yaml, encoding="utf-8")
            rep_a = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=Path(tmp),
                service_yaml_path=p,
            )
            self.assertFalse(rep_a.ok)
            self.assertIn("ADMISSION_NAMESPACE_MISMATCH", "\n".join(rep_a.errors))

        # Attack B: Duplicate `name:` key inside `metadata` (regex sees line 1, Knative sees line 2!)
        dup_key_yaml = f"""apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: {maya_spec.resource_id}
  name: {bob_spec.resource_id}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.yaml"
            p.write_text(dup_key_yaml, encoding="utf-8")
            rep_b = orchestrate_deploy(
                owner_email="maya.lin@acme.com",
                workforce_sub="sub-maya",
                app_name="clip-studio",
                app_dir=Path(tmp),
                service_yaml_path=p,
            )
            self.assertFalse(rep_b.ok)
            self.assertIn("MANIFEST_DUPLICATE_KEY", "\n".join(rep_b.errors))

    def test_iap_deploy_handler_blocks_owner_email_spoof_and_bucket_escape(self) -> None:
        """Defeats Theorem T7 Exploit #1 (`_OWNER_EMAIL` spoofing) and staging path escape."""
        mcp = VibeProvisionerMCP(execute=False)
        maya_spec = build_workspace_spec("maya.lin@acme.com", "sub-maya", "clip-studio")
        valid_headers = {
            "X-Goog-IAP-JWT-Assertion": "signed.jwt.token",
            "X-Goog-Authenticated-User-Email": "accounts.google.com:maya.lin@acme.com",
            "X-Goog-Authenticated-User-ID": "accounts.google.com:sub-maya",
        }
        valid_sha = "a" * 64

        # 1. Valid IAP-bound request succeeds and injects Maya's verified email server-side
        ok_res = mcp.handle_iap_deploy_request(
            headers=valid_headers,
            payload={
                "app_name": "clip-studio",
                "region": "us-west1",
                "bundle_gcs_uri": f"{maya_spec.gcs_managed_folder}staging/bundle-{valid_sha}.tar.gz",
                "bundle_sha256": valid_sha,
            },
        )
        self.assertEqual(ok_res["status"], "VERIFIED_BROKER_PLAN")
        self.assertEqual(ok_res["verified_owner"], "maya.lin@acme.com")

        # 2. Missing IAP JWT assertion rejected
        with self.assertRaises(IdentityBindingError):
            mcp.handle_iap_deploy_request(
                headers={"X-Goog-Authenticated-User-Email": "maya.lin@acme.com"},
                payload={
                    "app_name": "clip-studio",
                    "bundle_gcs_uri": f"{maya_spec.gcs_managed_folder}staging/bundle-{valid_sha}.tar.gz",
                    "bundle_sha256": valid_sha,
                },
            )

        # 3. Attempting to supply `owner_email` or `_OWNER_EMAIL` in payload rejected
        with self.assertRaises(IdentityBindingError):
            mcp.handle_iap_deploy_request(
                headers=valid_headers,
                payload={
                    "owner_email": "ceo@acme.com",
                    "app_name": "clip-studio",
                    "bundle_gcs_uri": f"{maya_spec.gcs_managed_folder}staging/bundle-{valid_sha}.tar.gz",
                    "bundle_sha256": valid_sha,
                },
            )

        # 4. Attempting to stage bundle from Bob's GCS Managed Folder rejected
        bob_spec = build_workspace_spec("bob@acme.com", "sub-bob", "clip-studio")
        with self.assertRaises(IdentityBindingError):
            mcp.handle_iap_deploy_request(
                headers=valid_headers,
                payload={
                    "app_name": "clip-studio",
                    "bundle_gcs_uri": f"{bob_spec.gcs_managed_folder}staging/bundle-{valid_sha}.tar.gz",
                    "bundle_sha256": valid_sha,
                },
            )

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

    def test_custom_housing_project_end_to_end_orchestration(self) -> None:
        """Verifies `vibe_workspace_spec.py --project-id` + `orchestrate_deploy` on a custom Housing Project."""
        import subprocess

        custom_project = "acme-mktg-vibe-host"
        spec_cli = SERVER_ROOT / "deploy-broker" / "vibe_workspace_spec.py"
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            svc_path = app_dir / "service.yaml"
            subprocess.run(
                [
                    sys.executable, str(spec_cli),
                    "--project-id", custom_project,
                    "--region", "europe-west1",
                    "--email", "growth@acme.com",
                    "--app", "campaign-hub",
                    "--render-service-yaml", str(svc_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            manifest_txt = svc_path.read_text(encoding="utf-8")
            self.assertNotIn("prj-vibe-factory", manifest_txt)
            self.assertIn("acme-mktg-vibe-host-vibe-state", manifest_txt)
            self.assertIn("projects/acme-mktg-vibe-host/locations/europe-west1/clusters/", manifest_txt)

            report = orchestrate_deploy(
                owner_email="growth@acme.com",
                workforce_sub="sub-growth",
                app_name="campaign-hub",
                app_dir=app_dir,
                service_yaml_path=svc_path,
                region="europe-west1",
                project_id=custom_project,
                mode="broker",
                apply=False,
            )
            self.assertTrue(report.ok, f"Custom Housing Project failed orchestration: {report.errors}")
            self.assertIn("acme-mktg-vibe-host", report.pinned_image_digest)


if __name__ == "__main__":
    unittest.main(verbosity=2)
