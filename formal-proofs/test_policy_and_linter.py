#!/usr/bin/env python3
"""Integration & Property Tests for `vibe_lint.py`, the 2-container Cloud Run
manifest template, hardened Terraform/SQL artifacts, and the zero-script,
zero-MCP `vibe-builder` plugin, with admin setup as plain `housing/` Terraform + bootstrap.sh.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
import string
import sys
import tempfile
import unittest

THIS_DIR = Path(__file__).resolve().parent
ROOT = THIS_DIR.parent
sys.path.insert(0, str(THIS_DIR))

from vibe_lint import lint_bundle, lint_service_manifest, lint_source_tree  # noqa: E402


def render_golden_manifest(
    project_id: str = "prj-vibe-factory",
    owner_slug: str = "mayalin1a2b3c4d",
    app_slug: str = "dealdesk-radar",
    pgsslmode: str = "require",
) -> str:
    resource_id = f"vibe--{owner_slug}--{app_slug}"
    sa_email = f"vrt-{owner_slug[:14]}-12345678@{project_id}.iam.gserviceaccount.com"
    # The manifest template is rendered server-side by vibe-publisher; builders never author it.
    tmpl_path = ROOT / "publisher" / "vibe_publisher" / "assets" / "service.tmpl.yaml"
    return string.Template(tmpl_path.read_text(encoding="utf-8")).safe_substitute(
        PROJECT_ID=project_id,
        STATE_BUCKET=f"{project_id}-vibe-state",
        VPC_NETWORK="vibe-housing-vpc",
        VPC_SUBNET="vibe-run-egress-snet",
        RESOURCE_ID=resource_id,
        OWNER_SLUG=owner_slug,
        OWNER_LABEL="0123456789abcdef0123456789abcdef",
        PUBLISHED_DAY="2026-12-03",
        APP_SLUG=app_slug,
        REGION="us-west1",
        RUNTIME_SA_EMAIL=sa_email,
        APP_IMAGE_DIGEST=f"us-west1-docker.pkg.dev/{project_id}/vibe-apps/dealdesk@sha256:1234567890abcdef",
        DB_URL_SECRET=f"{resource_id}--db-url",
        PGSSLMODE=pgsslmode,
    )


class TestVibePolicyAndPluginSplit(unittest.TestCase):
    def test_golden_direct_psc_template_passes_vibe_lint(self) -> None:
        rendered = render_golden_manifest()
        violations = lint_service_manifest(rendered)
        self.assertEqual(violations, [], f"Golden direct-PSC template failed lint: {violations}")
        self.assertEqual(lint_service_manifest(render_golden_manifest(pgsslmode="no-verify")), [])
        self.assertNotIn("pgbouncer", rendered.lower())
        self.assertNotIn("alloydb-proxy", rendered.lower())

    def test_vibe_lint_catches_duplicate_keys_merge_keys_and_multi_doc_yaml(self) -> None:
        # Duplicate YAML key smuggling must fail closed
        dup_yaml = "apiVersion: serving.knative.dev/v1\nmetadata:\n  name: vibe--alice123--ok\n  name: vibe--bob456--pwn\n"
        self.assertTrue(any("MANIFEST_DUPLICATE_KEY" in v for v in lint_service_manifest(dup_yaml)))

        # YAML merge key `<<` smuggling must fail closed
        merge_yaml = "base: &b\n  name: x\nmetadata:\n  <<: *b\n"
        self.assertTrue(any("MANIFEST_UNSAFE_YAML" in v for v in lint_service_manifest(merge_yaml)))

        # Multi-document YAML smuggling must fail closed
        multi_doc = lint_service_manifest("metadata:\n  name: a\n---\nmetadata:\n  name: b\n")
        self.assertTrue(any("MANIFEST_SYNTAX" in v for v in multi_doc))

    def test_vibe_lint_catches_cross_wired_secret_mutable_image_and_wrong_sa(self) -> None:
        base = render_golden_manifest()

        # 1. Cross-wired DB URL secret pointing to victim app's database
        cross_secret = base.replace(
            "vibe--mayalin1a2b3c4d--dealdesk-radar--db-url",
            "vibe--victim999999--payroll--db-url",
        )
        self.assertIn("DB_SECRET_SCOPE", "\n".join(lint_service_manifest(cross_secret)))

        # 1b. Missing PGSSLMODE=require on direct PSC connection
        no_tls = base.replace('value: "require"', 'value: "disable"')
        self.assertIn("DB_TLS_REQUIRED", "\n".join(lint_service_manifest(no_tls)))

        # 2. Cross-wired GCS Managed Folder or missing trailing `/`
        cross_gcs = base.replace(
            "tenants/mayalin1a2b3c4d/dealdesk-radar/",
            "tenants/victim999999/payroll/",
        )
        self.assertIn("GCS_TENANT_FOLDER_MATCH", "\n".join(lint_service_manifest(cross_gcs)))

        no_slash_gcs = base.replace(
            "tenants/mayalin1a2b3c4d/dealdesk-radar/",
            "tenants/mayalin1a2b3c4d/dealdesk-radar",
        )
        self.assertIn("GCS_TENANT_FOLDER_MATCH", "\n".join(lint_service_manifest(no_slash_gcs)))

        # 3. Shared/privileged SA (`sa-vibe-publisher` or victim SA) attached to pod
        bad_sa = base.replace(
            "vrt-mayalin1a2b3c4-12345678@prj-vibe-factory.iam.gserviceaccount.com",
            "sa-vibe-publisher@prj-vibe-factory.iam.gserviceaccount.com",
        )
        self.assertIn("RUNTIME_SA_SCOPE", "\n".join(lint_service_manifest(bad_sa)))

        # 4. Mutable `:latest` tag instead of `@sha256:`
        mutable_img = base.replace("@sha256:1234567890abcdef", ":latest")
        self.assertIn("IMMUTABLE_DIGEST", "\n".join(lint_service_manifest(mutable_img)))

    def test_vibe_lint_catches_connection_storm_missing_iap_and_unencrypted_db(self) -> None:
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
          image: "gcr.io/bad/app:latest"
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
        self.assertIn("RUNTIME_SA_SCOPE", violations)
        self.assertIn("IMMUTABLE_DIGEST", violations)
        self.assertIn("FINOPS_MINSCALE", violations)
        self.assertIn("FINOPS_POOL_MIN", violations)
        self.assertIn("CONN_STORM_OVERFLOW", violations)
        self.assertIn("DB_TLS_REQUIRED", violations)
        self.assertIn("COLD_WAKE_TIMEOUT", violations)

    def test_alloydb_ai_search_recipes_pass_lint(self) -> None:
        recipes_dir = ROOT / "vibe-builder" / "skills" / "alloydb-ai-data" / "references"
        self.assertEqual(lint_source_tree(recipes_dir), [])

    def test_vibe_lint_catches_ai_search_rls_and_trigger_antipatterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_sql = Path(tmp) / "bad_queries.sql"
            bad_sql.write_text(
                "CREATE EXTENSION age;\n"
                "CREATE EXTENSION alloydb_ai_nl;\n"
                "CREATE TABLE assets (banner_image BYTEA);\n"
                "SELECT * FROM docs ORDER BY content <@> 'err' DESC;\n"
                "SELECT google_columnar_engine_add('iceberg_ci_otel_spans');\n"
                "ALTER TRIGGER _vibe_guard_bulk_delete ON deals RENAME TO disabled_guard;\n"
                "SELECT set_config('app.iap_user_email', 'a@b.com', false);\n"
                "SELECT google_ml.embedding('gemini-embedding-001', 'milk')::vector(768);\n"
                "SELECT google_ml.embedding('text-embedding-005', 'milk')::vector(3072);\n",
                encoding="utf-8",
            )
            bad_py = Path(tmp) / "upload.py"
            bad_py.write_text(
                "blob.make_public()\n"
                "email = request.headers.get('x-user-email')\n",
                encoding="utf-8",
            )
            violations_list = lint_source_tree(Path(tmp))
            violations = "\n".join(violations_list)
            self.assertIn("UNSUPPORTED_GRAPH_EXT", violations)
            self.assertIn("LEGACY_NL_EXT", violations)
            self.assertIn("BLOB_IN_EXPRESS_TRAP", violations)
            self.assertIn("PUBLIC_GCS_LEAK", violations)
            self.assertIn("BM25_SIGN_BUG", violations)
            self.assertEqual(
                sum(1 for v in violations_list if "EMBEDDING_DIM_MISMATCH" in v),
                2,
            )
            self.assertIn("ICEBERG_COLUMNAR_TRAP", violations)
            self.assertIn("RING1_TRIGGER_TAMPER", violations)
            self.assertIn("SESSION_GUC_POOL_BLEED", violations)
            self.assertIn("SPOOFABLE_AUTH_HEADER", violations)

    def test_bundle_gate_blocks_migration_privilege_and_hidden_build_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "migrations").mkdir()
            (root / "dist").mkdir()
            (root / "migrations" / "0001_init.sql").write_text(
                "CREATE TABLE deals (id bigint primary key, owner_email text not null);\n"
                "ALTER TABLE deals ENABLE ROW LEVEL SECURITY;\n",
                encoding="utf-8",
            )
            # Missing Dockerfile -> layout violation; clean migration -> no privilege violation.
            clean = "\n".join(lint_bundle(root))
            self.assertIn("BUNDLE_LAYOUT", clean)
            self.assertNotIn("MIGRATION_", clean)

            (root / "Dockerfile").write_text("FROM node:22-slim\n", encoding="utf-8")
            self.assertEqual(lint_bundle(root), [])

            (root / "migrations" / "0002_pwn.sql").write_text(
                "RESET ROLE;\nCREATE ROLE evil;\nDROP EVENT TRIGGER _vibe_guard;\n"
                "UPDATE _vibe_security.audit SET x = 1;\nCOMMIT;\n",
                encoding="utf-8",
            )
            # Build output is scanned in strict (server-side) mode only.
            (root / "dist" / "server.js").write_text(
                "setInterval(() => pool.query('SELECT 1'), 60000);\n", encoding="utf-8"
            )
            strict = "\n".join(lint_bundle(root))
            self.assertIn("MIGRATION_PRIVILEGE", strict)
            self.assertIn("MIGRATION_TXN_CONTROL", strict)
            self.assertIn("FINOPS_PINGER", strict)
            self.assertNotIn("FINOPS_PINGER", "\n".join(lint_source_tree(root)))

            # The same SQL outside `migrations/` is not subject to migration privilege rules.
            (root / "migrations" / "0002_pwn.sql").rename(root / "notes.sql")
            self.assertNotIn("MIGRATION_PRIVILEGE", "\n".join(lint_bundle(root)))

    def test_builder_plugin_is_declarative_and_housing_is_not_installable(self) -> None:
        builder_dir = ROOT / "vibe-builder"
        scripts = [p for p in builder_dir.rglob("*") if p.is_file() and p.suffix in {".py", ".sh", ".tf"}]
        self.assertEqual(scripts, [], f"Expected 0 scripts/.tf in vibe-builder, found: {scripts}")
        self.assertEqual(list(builder_dir.rglob("*mcp_config*")), [])

        b_manifest = json.loads((builder_dir / "plugin.json").read_text(encoding="utf-8"))
        mkt_agents = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
        mkt_claude = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(b_manifest["name"], "vibe-builder")
        self.assertEqual(b_manifest["extensions"]["antigravity"]["companionPlugins"], ["google-cloud-developer"])
        self.assertEqual([p["source"] for p in mkt_agents["plugins"]], ["./vibe-builder"])
        self.assertEqual([p["source"] for p in mkt_claude["plugins"]], ["./vibe-builder"])

        # Admin tooling is plain Terraform + a script, never a plugin or skill.
        self.assertTrue((ROOT / "housing" / "bootstrap.sh").is_file())
        self.assertFalse((ROOT / "vibe-server").exists())
        self.assertEqual(list((ROOT / "housing").rglob("SKILL.md")), [])

    def test_generated_workgroup_skill_is_small_and_complete(self) -> None:
        tpl = (ROOT / "housing" / "terraform" / "workgroup_skill.md.tftpl").read_text(encoding="utf-8")
        outputs_tf = (ROOT / "housing" / "terraform" / "outputs.tf").read_text(encoding="utf-8")
        placeholders = set(re.findall(r"\$\{([a-z_]+)\}", tpl))
        self.assertNotIn("%{", tpl, "keep the template directive-free")
        for name in placeholders:
            self.assertRegex(outputs_tf, rf"\b{name}\s*=", f"templatefile() does not pass `{name}`")

        values = {
            "org_slug": "acme",
            "company_domain": "acme.com",
            "publisher_url": "https://vibe-publisher-abc-uw.a.run.app",
            "allowed_email_domains": "acme.com",
            "team_share": "group:vibe-team@acme.com",
            "builders_group": "group:vibe-builders@acme.com",
            "admin_contact": "#platform-help",
        }
        self.assertEqual(placeholders, set(values))
        rendered = re.sub(r"\$\{([a-z_]+)\}", lambda m: values[m.group(1)], tpl)

        front = re.match(r"^---\nname: (.+)\ndescription: \"(.+)\"\n---\n", rendered)
        self.assertIsNotNone(front)
        self.assertEqual(front.group(1), "acme-vibe-workgroup")
        self.assertLess(len(front.group(2)), 1024)
        self.assertLess(len(rendered.splitlines()), 40, "the workgroup skill should stay tiny")
        for needle in ("vibe-publish", "PGlite", values["publisher_url"], values["team_share"]):
            self.assertIn(needle, rendered)
        # The procedure lives in vibe-publish, which must read this config.
        publish = (ROOT / "vibe-builder" / "skills" / "vibe-publish" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("-vibe-workgroup", publish)
        self.assertIn("publisher_url", publish)
        self.assertNotIn("vibe-admin-bootstrap", publish)
        self.assertIn('output "workgroup_plugin_json"', outputs_tf)
        bootstrap_sh = (ROOT / "housing" / "bootstrap.sh").read_text(encoding="utf-8")
        self.assertIn("workgroup_plugin_json", bootstrap_sh)

    def test_vibe_apps_sidecar_manifest_and_zero_deps(self) -> None:
        sidecar_dir = ROOT / "vibe-builder" / "sidecars" / "vibe-apps"
        manifest = json.loads((sidecar_dir / "sidecar.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["command"], "node")
        self.assertEqual(manifest["args"], ["main.mjs"])
        self.assertTrue(manifest["has_web_ui"])
        views = manifest["ui_config"]["views"]
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]["entrypoint"], "SIDECAR_UI_ENTRYPOINT_AUX_PANE")
        self.assertEqual(views[0]["path"], "/")
        self.assertTrue((sidecar_dir / "main.mjs").is_file())
        self.assertTrue((sidecar_dir / "lib.mjs").is_file())
        self.assertTrue((sidecar_dir / "index.html").is_file())
        # Zero npm dependencies or node_modules inside the plugin.
        self.assertEqual(list((ROOT / "vibe-builder").rglob("package.json")), [])
        self.assertEqual(list((ROOT / "vibe-builder").rglob("node_modules")), [])
        html = (sidecar_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn('<script src="/preload.js"></script>', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
