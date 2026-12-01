#!/usr/bin/env python3
"""Integration & Property Tests linking `policy_engine.py`, `server.py`, and `vibe_lint.py`
to the Z3 formal invariants.
"""

from __future__ import annotations

from pathlib import Path
import string
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "vibe-server" / "mcp-provisioner"))
sys.path.insert(0, str(ROOT / "vibe-server" / "deploy-broker"))

from policy_engine import build_workspace_spec, derive_owner_slug, generate_iam_bindings  # noqa: E402
from server import VibeProvisionerMCP  # noqa: E402
from vibe_lint import lint_service_manifest, lint_source_tree  # noqa: E402


class TestSharedProjectImplementation(unittest.TestCase):
    def test_collision_resistance_maya_vs_maya_lin(self) -> None:
        """Verifies the exact V1 prefix-collision pair (`maya` vs `maya-lin`) is disjoint in V2."""
        s_maya = build_workspace_spec("maya@acme.com", "sub-101", "lin-payroll")
        s_mayalin = build_workspace_spec("maya-lin@acme.com", "sub-102", "payroll")

        self.assertNotIn("-", s_maya.owner_slug)
        self.assertNotIn("-", s_mayalin.owner_slug)
        self.assertNotEqual(s_maya.owner_slug, s_mayalin.owner_slug)
        self.assertNotEqual(s_maya.resource_id, s_mayalin.resource_id)
        self.assertFalse(s_mayalin.resource_id.startswith(f"vibe--{s_maya.owner_slug}--"))
        self.assertFalse(s_maya.resource_id.startswith(f"vibe--{s_mayalin.owner_slug}--"))
        self.assertLessEqual(len(s_maya.runtime_sa_id), 30)
        self.assertLessEqual(len(s_mayalin.runtime_sa_id), 30)

    def test_double_hyphen_rejected_in_app_slug(self) -> None:
        with self.assertRaises(ValueError):
            build_workspace_spec("maya@acme.com", "sub-101", "bad--delimiter")

    def test_act_as_bound_only_on_service_account_resource(self) -> None:
        spec = build_workspace_spec("maya@acme.com", "sub-101", "dealdesk-radar")
        iam = generate_iam_bindings(spec)
        for binding in iam["project_conditional_bindings"]:
            self.assertNotEqual(binding["role"], "roles/iam.serviceAccountUser")
        sa_binding = iam["service_account_resource_bindings"]
        self.assertEqual(sa_binding["role"], "roles/iam.serviceAccountUser")
        self.assertTrue(sa_binding["resource"].endswith(spec.runtime_sa_email))

    def test_golden_template_passes_vibe_lint(self) -> None:
        mcp = VibeProvisionerMCP()
        res = mcp.vibe_create_workspace(
            oidc_verified_email="maya.lin@acme.com",
            oidc_workforce_sub="sub-maya-001",
            app_name="dealdesk-radar",
            region="us-west1",
        )
        ws = res["workspace"]
        tmpl_path = ROOT / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"
        rendered = string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(
            PROJECT_ID=ws["project_id"],
            STATE_BUCKET=ws["state_bucket"],
            VPC_NETWORK=ws["vpc_network"],
            VPC_SUBNET=ws["vpc_subnet"],
            RESOURCE_ID=ws["resource_id"],
            OWNER_SLUG=ws["owner_slug"],
            APP_SLUG=ws["app_slug"],
            REGION=ws["region"],
            RUNTIME_SA_EMAIL=ws["runtime_sa_email"],
            APP_IMAGE_DIGEST=f"us-west1-docker.pkg.dev/{ws['project_id']}/apps/dealdesk@sha256:1234",
            DB_RUNTIME_ROLE=ws["db_runtime_role"],
            DB_RUNTIME_ROLE_URLENC=ws["db_runtime_role"].replace("@", "%40"),
        )
        violations = lint_service_manifest(rendered)
        self.assertEqual(violations, [], f"Golden template failed lint: {violations}")

    def test_custom_housing_project_and_config_file_parameterization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "vibe-housing.json"
            cfg_path.write_text(
                '{"project_id":"acme-eu-vibe-host","region":"europe-west2",'
                '"state_bucket":"acme-eu-vibe-host-vibe-state","vpc_network":"eu-vibe-vpc",'
                '"vpc_subnet":"eu-egress-snet","org_tag_namespace":"acme-eu-vibe-host",'
                '"workforce_pool_id":"google-workspace"}',
                encoding="utf-8",
            )
            spec = build_workspace_spec(
                "claire@acme.com",
                "sub-claire",
                "brand-portal",
                housing_config_path=cfg_path,
            )
            self.assertEqual(spec.project_id, "acme-eu-vibe-host")
            self.assertEqual(spec.region, "europe-west2")
            self.assertEqual(spec.state_bucket, "acme-eu-vibe-host-vibe-state")
            self.assertEqual(spec.vpc_network, "eu-vibe-vpc")
            self.assertEqual(spec.vpc_subnet, "eu-egress-snet")
            self.assertEqual(spec.builder_principal, "user:claire@acme.com")
            self.assertTrue(spec.runtime_sa_email.endswith("@acme-eu-vibe-host.iam.gserviceaccount.com"))
            self.assertTrue(spec.gcs_managed_folder.startswith("gs://acme-eu-vibe-host-vibe-state/tenants/"))
            iam = generate_iam_bindings(spec)
            self.assertIn("acme-eu-vibe-host/vibe-owner", iam["resource_tags"])

    def test_vibe_lint_catches_connection_storm_and_missing_iap(self) -> None:
        bad_yaml = """
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: vibe-maya-lin-bad
  annotations:
    run.googleapis.com/iap-enabled: "false"
spec:
  template:
    metadata:
      annotations:
        autoscaling.knative.dev/minScale: "1"
        autoscaling.knative.dev/maxScale: "30"
    spec:
      containers:
        - name: app
          env:
            - name: DATABASE_URL
              value: "postgresql://user@127.0.0.1:5432/postgres?connect_timeout=5"
        - name: pgbouncer
          env:
            - name: DEFAULT_POOL_SIZE
              value: "15"
"""
        violations = lint_service_manifest(bad_yaml)
        joined = "\n".join(violations)
        self.assertIn("MANIFEST_NAMESPACE", joined)
        self.assertIn("SECURITY_IAP", joined)
        self.assertIn("FINOPS_MINSCALE", joined)
        self.assertIn("CONN_STORM_OVERFLOW", joined)
        self.assertIn("PGBOUNCER_BYPASS", joined)
        self.assertIn("COLD_WAKE_TIMEOUT", joined)

    def test_alloydb_ai_search_recipes_pass_lint(self) -> None:
        recipes_dir = ROOT / "vibe-builder" / "skills" / "alloydb-ai-data" / "references"
        self.assertEqual(lint_source_tree(recipes_dir), [])

    def test_vibe_lint_catches_ai_search_antipatterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_sql = Path(tmp) / "bad_queries.sql"
            bad_sql.write_text(
                "CREATE EXTENSION age;\n"
                "CREATE EXTENSION alloydb_ai_nl;\n"
                "CREATE TABLE assets (banner_image BYTEA);\n"
                "SELECT * FROM docs ORDER BY content <@> 'err' DESC;\n"
                "SELECT google_columnar_engine_add('iceberg_ci_otel_spans');\n",
                encoding="utf-8",
            )
            bad_py = Path(tmp) / "upload.py"
            bad_py.write_text("blob.make_public()\n", encoding="utf-8")
            violations = "\n".join(lint_source_tree(Path(tmp)))
            self.assertIn("UNSUPPORTED_GRAPH_EXT", violations)
            self.assertIn("LEGACY_NL_EXT", violations)
            self.assertIn("BLOB_IN_EXPRESS_TRAP", violations)
            self.assertIn("PUBLIC_GCS_LEAK", violations)
            self.assertIn("BM25_SIGN_BUG", violations)
            self.assertIn("ICEBERG_COLUMNAR_TRAP", violations)

    def test_vibe_lint_skips_vibe_kit_and_bootstrap_sql(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            kit_assets = tdir / ".vibe_kit" / "assets"
            kit_assets.mkdir(parents=True)
            (kit_assets / "platform_bootstrap_v2.sql").write_text(
                (ROOT / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "platform_bootstrap_v2.sql").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (tdir / "app.py").write_text("def handler():\n    return {'ok': True}\n", encoding="utf-8")
            self.assertEqual(lint_source_tree(tdir), [])

    def test_split_builder_and_server_plugins_and_zero_script_skills(self) -> None:
        import json

        builder_dir = ROOT / "vibe-builder"
        server_dir = ROOT / "vibe-server"

        # 1. End-user `vibe-builder` folder contains ZERO .py, .sh, or .tf files anywhere
        builder_code = [
            p for p in builder_dir.rglob("*")
            if p.is_file() and p.suffix in {".py", ".sh", ".tf"}
        ]
        self.assertEqual(builder_code, [], f"Expected 0 scripts/HCL in vibe-builder/, found: {builder_code}")

        # 2. Admin `vibe-server/skills` contains ZERO .py or .sh scripts
        server_skill_scripts = [
            p for p in (server_dir / "skills").rglob("*")
            if p.is_file() and p.suffix in {".py", ".sh"}
        ]
        self.assertEqual(server_skill_scripts, [], f"Expected 0 scripts in vibe-server/skills/, found: {server_skill_scripts}")

        # 3. Both Antigravity plugin manifests & marketplace registries are valid and aligned
        b_manifest = json.loads((builder_dir / "plugin.json").read_text(encoding="utf-8"))
        s_manifest = json.loads((server_dir / "plugin.json").read_text(encoding="utf-8"))
        mkt_agents = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
        mkt_claude = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))

        self.assertEqual(b_manifest["name"], "vibe-builder")
        self.assertEqual(s_manifest["name"], "vibe-server")
        self.assertEqual([p["name"] for p in mkt_agents["plugins"]], ["vibe-builder", "vibe-server"])
        self.assertEqual([p["source"] for p in mkt_claude["plugins"]], ["./vibe-builder", "./vibe-server"])

        admin_skill = (server_dir / "skills" / "vibe-admin-bootstrap" / "SKILL.md").read_text(encoding="utf-8")
        tmpl = (server_dir / "skills" / "vibe-admin-bootstrap" / "references" / "workgroup_skill_template.md").read_text(encoding="utf-8")
        self.assertIn("google-cicd-terraform", admin_skill)
        self.assertIn("vibe-express-shared", tmpl)
        self.assertIn("gcp_playbook.md", tmpl)


if __name__ == "__main__":
    unittest.main(verbosity=2)


