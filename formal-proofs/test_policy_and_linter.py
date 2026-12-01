#!/usr/bin/env python3
"""Integration & Property Tests linking `policy_engine.py` and `vibe_lint.py`
to the Z3 formal invariants and verifying the zero-script, zero-MCP, 2-container
`vibe-builder` + `vibe-server` plugin split.
"""

from __future__ import annotations

import json
from pathlib import Path
import string
import sys
import tempfile
import unittest

THIS_DIR = Path(__file__).resolve().parent
ROOT = THIS_DIR.parent
sys.path.insert(0, str(THIS_DIR))

from policy_engine import build_workspace_spec, generate_iam_bindings  # noqa: E402
from vibe_lint import (  # noqa: E402
    ManifestParseError,
    lint_service_manifest,
    lint_source_tree,
    parse_strict_knative_yaml,
)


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
        self.assertEqual(
            iam["service_account_resource_bindings"]["role"],
            "roles/iam.serviceAccountUser",
        )

    def test_golden_2_container_template_passes_vibe_lint(self) -> None:
        spec = build_workspace_spec("maya.lin@acme.com", "sub-maya-001", "dealdesk-radar", region="us-west1")
        tmpl_path = ROOT / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"
        rendered = string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(
            PROJECT_ID=spec.project_id,
            STATE_BUCKET=spec.state_bucket,
            VPC_NETWORK=spec.vpc_network,
            VPC_SUBNET=spec.vpc_subnet,
            RESOURCE_ID=spec.resource_id,
            OWNER_SLUG=spec.owner_slug,
            APP_SLUG=spec.app_slug,
            REGION=spec.region,
            RUNTIME_SA_EMAIL=spec.runtime_sa_email,
            APP_IMAGE_DIGEST=f"us-west1-docker.pkg.dev/{spec.project_id}/vibe-apps/dealdesk@sha256:1234",
            DB_RUNTIME_ROLE=spec.db_runtime_role,
            DB_RUNTIME_ROLE_URLENC=spec.db_runtime_role.replace("@", "%40"),
        )
        violations = lint_service_manifest(rendered)
        self.assertEqual(violations, [], f"Golden 2-container template failed lint: {violations}")
        self.assertNotIn("pgbouncer", rendered.lower())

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

    def test_vibe_lint_catches_connection_storm_missing_iap_and_duplicate_keys(self) -> None:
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
              value: "postgresql://user@10.0.0.5:5432/postgres?connect_timeout=5"
            - name: VIBE_DB_POOL_MIN
              value: "2"
            - name: VIBE_DB_POOL_MAX
              value: "15"
"""
        violations = "\n".join(lint_service_manifest(bad_yaml))
        self.assertIn("MANIFEST_NAMESPACE", violations)
        self.assertIn("SECURITY_IAP", violations)
        self.assertIn("FINOPS_MINSCALE", violations)
        self.assertIn("FINOPS_POOL_MIN", violations)
        self.assertIn("CONN_STORM_OVERFLOW", violations)
        self.assertIn("AUTH_PROXY_BYPASS", violations)
        self.assertIn("COLD_WAKE_TIMEOUT", violations)

        with self.assertRaises(ManifestParseError):
            parse_strict_knative_yaml("metadata:\n  name: a\n  name: b\n")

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

    def test_split_plugins_contain_zero_scripts_zero_mcp_and_zero_pgbouncer(self) -> None:
        builder_dir = ROOT / "vibe-builder"
        server_dir = ROOT / "vibe-server"

        # 1. Neither plugin contains ANY .py or .sh scripts or MCP server configs
        for plugin_dir in (builder_dir, server_dir):
            scripts = [p for p in plugin_dir.rglob("*") if p.is_file() and p.suffix in {".py", ".sh"}]
            self.assertEqual(scripts, [], f"Expected 0 scripts in {plugin_dir}, found: {scripts}")
            mcp_files = list(plugin_dir.rglob("*mcp_config*"))
            self.assertEqual(mcp_files, [], f"Expected 0 MCP configs in {plugin_dir}, found: {mcp_files}")

        # 2. End-user `vibe-builder` contains zero .tf files
        builder_tf = list(builder_dir.rglob("*.tf"))
        self.assertEqual(builder_tf, [])

        # 3. Both Antigravity plugin manifests & marketplace registries are valid
        b_manifest = json.loads((builder_dir / "plugin.json").read_text(encoding="utf-8"))
        s_manifest = json.loads((server_dir / "plugin.json").read_text(encoding="utf-8"))
        mkt_agents = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
        mkt_claude = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))

        self.assertEqual(b_manifest["name"], "vibe-builder")
        self.assertEqual(s_manifest["name"], "vibe-server")
        self.assertEqual(b_manifest["companionPlugins"], ["google-cloud-developer"])
        self.assertEqual(s_manifest["companionPlugins"], ["google-cloud-developer"])
        self.assertEqual([p["name"] for p in mkt_agents["plugins"]], ["vibe-builder", "vibe-server"])
        self.assertEqual([p["source"] for p in mkt_claude["plugins"]], ["./vibe-builder", "./vibe-server"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
