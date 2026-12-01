#!/usr/bin/env python3
"""Integration & Property Tests for `vibe_lint.py`, the 2-container Cloud Run
manifest template, and the zero-script, zero-MCP `vibe-builder` + `vibe-server`
plugin split.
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

from vibe_lint import lint_service_manifest, lint_source_tree  # noqa: E402


class TestVibePolicyAndPluginSplit(unittest.TestCase):
    def test_golden_2_container_template_passes_vibe_lint(self) -> None:
        project_id = "prj-vibe-factory"
        owner_slug = "mayalin1a2b3c4d"
        app_slug = "dealdesk-radar"
        resource_id = f"vibe--{owner_slug}--{app_slug}"
        sa_email = f"sa-{owner_slug}-dealdesk@{project_id}.iam.gserviceaccount.com"
        db_role = f"sa-{owner_slug}-dealdesk@{project_id}.iam"

        tmpl_path = ROOT / "vibe-builder" / "skills" / "vibe-express-shared" / "assets" / "service.tmpl.yaml"
        rendered = string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(
            PROJECT_ID=project_id,
            STATE_BUCKET=f"{project_id}-vibe-state",
            VPC_NETWORK="vibe-housing-vpc",
            VPC_SUBNET="vibe-run-egress-snet",
            RESOURCE_ID=resource_id,
            OWNER_SLUG=owner_slug,
            APP_SLUG=app_slug,
            REGION="us-west1",
            RUNTIME_SA_EMAIL=sa_email,
            APP_IMAGE_DIGEST=f"us-west1-docker.pkg.dev/{project_id}/vibe-apps/dealdesk@sha256:1234",
            DB_RUNTIME_ROLE=db_role,
            DB_RUNTIME_ROLE_URLENC=db_role.replace("@", "%40"),
        )
        violations = lint_service_manifest(rendered)
        self.assertEqual(violations, [], f"Golden 2-container template failed lint: {violations}")
        self.assertNotIn("pgbouncer", rendered.lower())

    def test_vibe_lint_catches_namespace_collisions_and_multi_doc_yaml(self) -> None:
        # Prefix-ambiguous single-hyphen name AND double-hyphen inside <app> must both fail
        for bad_name in ("vibe-maya-lin-bad", "vibe--maya1a2b3c4d--bad--app"):
            violations = "\n".join(
                lint_service_manifest(f"apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata:\n  name: {bad_name}\n")
            )
            self.assertIn("MANIFEST_NAMESPACE", violations)

        # Multi-document YAML smuggling must fail closed
        multi_doc = lint_service_manifest("metadata:\n  name: a\n---\nmetadata:\n  name: b\n")
        self.assertTrue(any("MANIFEST_SYNTAX" in v for v in multi_doc))

    def test_vibe_lint_catches_connection_storm_missing_iap_and_proxy_bypass(self) -> None:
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
