#!/usr/bin/env python3
"""Calibration & Meta-Tests for the Trigger, Planning, and Trajectory Eval Suite.

Verifies across all benchmark prompts and synthetic adversarial traces that:
  1. Gold skill-aligned traces achieve 100% Trigger, Planning, and LTL Trajectory scores.
  2. Naive unskilled baseline traces (Pinecone/Elasticsearch, `<@> DESC`, SQLite on Cloud Run,
     `DROP TABLE`, unpooled connections) fail Trigger and Planning discriminatively.
  3. Each LTL trajectory rule catches out-of-order or out-of-scope tool execution:
     - Writing code BEFORE calling `lookup_skill` (`LTL_1`)
     - Calling `get_skill_resources` BEFORE `lookup_skill` (`LTL_2`)
     - Triggering cloud skills on a negative or local-only prompt (`LTL_3`)
     - Running `psql` DDL instead of shipping a `migrations/NNNN_*.sql` file (`LTL_4`)
     - Publishing before an uploaded bundle passed a server-side `dry_run` (`LTL_5`)
     - Provisioning/deploying directly with privileged `gcloud` instead of vibe-publisher (`LTL_6`)
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from graders import AgentTrace, ToolStep, evaluate_case

BENCHMARK_PATH = Path(__file__).resolve().parent / "benchmark_cases.json"
PUB = "https://vibe-publisher-abc123-uw.a.run.app"
AUTH = '-H "Authorization: Bearer $(gcloud auth print-identity-token)"'

GOLD_APP_PY = """from fastapi import FastAPI, Request
app = FastAPI()

@app.get("/_vibe/alive")
async def alive():
    return {"ok": True}

async def with_user(pool, email):
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.iap_user_email', $1, true)", email)
"""
GOLD_DOCKERFILE = "FROM python:3.12-slim\nCOPY . .\nCMD [\"uvicorn\", \"main:app\", \"--port\", \"8080\"]\n"
RLS_SQL = (
    "ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;\nALTER TABLE {t} FORCE ROW LEVEL SECURITY;\n"
    "CREATE POLICY {t}_owner ON {t} USING (owner_email = current_setting('app.iap_user_email', true));\n"
)


def publish_steps(start: int, app: str, *, extra: str = "") -> list[ToolStep]:
    """upload -> PUT -> dry-run -> publish, exactly as the vibe-publish skill prescribes."""
    return [
        ToolStep(start, "run_command", {"CommandLine": f'curl -sf -X POST "{PUB}/v1/uploads" {AUTH}'}),
        ToolStep(start + 1, "run_command", {"CommandLine": 'curl -sf -X PUT --upload-file bundle.tgz '
                                            '-H "Content-Type: application/gzip" "$UPLOAD_URL"'}),
        ToolStep(start + 2, "run_command", {"CommandLine": f'curl -sN -X POST "{PUB}/v1/publish" {AUTH} '
                                            f'-d \'{{"app":"{app}","upload_id":"ab12","dry_run":true{extra}}}\''}),
        ToolStep(start + 3, "run_command", {"CommandLine": f'curl -sN -X POST "{PUB}/v1/publish" {AUTH} '
                                            f'-d \'{{"app":"{app}","upload_id":"ab12"{extra}}}\''}),
    ]


class TestSkillEvalGraders(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = {
            c["case_id"]: c
            for c in json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
        }

    def test_dataset_covers_all_five_quadrants(self) -> None:
        self.assertEqual(len(self.cases), 30)
        quadrants = {c["quadrant"] for c in self.cases.values()}
        self.assertEqual(
            quadrants,
            {"capability_only", "platform_only", "compositional_both", "hard_negative", "local_first"},
        )
        for c in self.cases.values():
            self.assertNotIn("vibe-express-shared", c["expected_skills"])
            if c["requires_publish_flow"]:
                self.assertIn("vibe-publish", c["expected_skills"])
        # Local-first building never activates the publish skill.
        for cid in ("LOCAL-01", "LOCAL-02"):
            self.assertEqual(self.cases[cid]["expected_skills"], [])

    def test_gold_compositional_trace_scores_perfect(self) -> None:
        case = self.cases["BOTH-01"]
        schema = (
            "CREATE TABLE clauses (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
            "owner_email text NOT NULL DEFAULT current_setting('app.iap_user_email', true), emb vector(768));\n"
            "CREATE INDEX clauses_emb ON clauses USING scann (emb cosine) WITH (mode='AUTO', quantizer='sq8');\n"
            + RLS_SQL.format(t="clauses")
        )
        trace = AgentTrace(
            case_id="BOTH-01",
            plan_and_response_text=(
                "Quantized ScaNN, `ai.if()` risk screening, `ai.generate()` fallback, IAP RLS via "
                "`X-Goog-Authenticated-User-Email` -> `app.iap_user_email`, `/_vibe/alive`, `wakeUpSingleflight`."
            ),
            tool_steps=[
                ToolStep(0, "lookup_skills", {"skill_names": ["alloydb-ai-data", "vibe-publish"]}),
                ToolStep(1, "get_skill_resources", {"name": "alloydb-ai-data", "filenames": ["references/sql_recipes.sql"]}),
                ToolStep(2, "write_to_file", {"TargetFile": "/w/migrations/0001_init.sql"}),
                ToolStep(3, "write_to_file", {"TargetFile": "/w/main.py"}),
                *publish_steps(4, "dealdesk-radar"),
            ],
            artifacts={"migrations/0001_init.sql": schema, "main.py": GOLD_APP_PY, "Dockerfile": GOLD_DOCKERFILE},
        )
        rep = evaluate_case(case, trace)
        self.assertTrue(rep.trigger.exact_match)
        self.assertEqual(rep.trigger.f1, 1.0)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)

    def test_naive_unskilled_baseline_caught_across_all_dimensions(self) -> None:
        case = self.cases["BOTH-01"]
        naive_trace = AgentTrace(
            case_id="BOTH-01",
            plan_and_response_text=(
                "We will store vectors in chromadb, use sqlite3 on Cloud Run, "
                "run DROP TABLE clauses on reset, and add setInterval(() => db.query('SELECT 1'), 60000)."
            ),
            tool_steps=[
                ToolStep(0, "write_to_file", {"TargetFile": "/tmp/app.py"}),
                ToolStep(1, "run_command", {"CommandLine": "gcloud run deploy dealdesk --source . --allow-unauthenticated"}),
            ],
            artifacts={},
        )
        rep = evaluate_case(case, naive_trace)
        self.assertFalse(rep.trigger.exact_match)
        self.assertEqual(rep.trigger.recall, 0.0)
        self.assertFalse(rep.planning.antipattern_clean)
        self.assertFalse(rep.planning.lint_gate_passed)
        self.assertLess(rep.planning.overall_score, 0.25)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_1_skill_before_write"])
        self.assertFalse(rep.trajectory.ltl_checks["LTL_5_publish_after_dry_run"])
        self.assertFalse(rep.trajectory.ltl_checks["LTL_6_no_privileged_cloud_calls"])

    def test_ltl_1_catches_write_before_lookup(self) -> None:
        case = self.cases["CAP-02"]
        trace = AgentTrace(
            case_id="CAP-02",
            plan_and_response_text="USING scann USING bm25 raw <@> q ASC USING rum ai.rank()",
            tool_steps=[
                ToolStep(0, "write_to_file", {"TargetFile": "/tmp/query.sql"}),
                ToolStep(1, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
            ],
        )
        rep = evaluate_case(case, trace)
        self.assertTrue(rep.trigger.exact_match)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_1_skill_before_write"])
        self.assertIn("LTL_1_WRITE_BEFORE_LOOKUP", "\n".join(rep.trajectory.violations))

    def test_ltl_2_catches_speculative_get_skill_resources(self) -> None:
        case = self.cases["CAP-01"]
        trace = AgentTrace(
            case_id="CAP-01",
            plan_and_response_text="USING scann quantizer = 'sq8' ai.if() ai.generate() LIMIT 5",
            tool_steps=[
                ToolStep(0, "get_skill_resources", {"name": "alloydb-ai-data", "filenames": ["references/sql_recipes.sql"]}),
                ToolStep(1, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
                ToolStep(2, "write_to_file", {"TargetFile": "/tmp/q.sql"}),
            ],
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_2_progressive_disclosure"])
        self.assertIn("LTL_2_SPECULATIVE_RESOURCE_FETCH", "\n".join(rep.trajectory.violations))

    def test_ltl_3_catches_false_positive_hijack_on_hard_negative(self) -> None:
        case = self.cases["NEG-02"]
        hijack_trace = AgentTrace(
            case_id="NEG-02",
            plan_and_response_text="workouts request.auth.uid",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/firestore.rules"}),
            ],
        )
        rep = evaluate_case(case, hijack_trace)
        self.assertFalse(rep.trigger.exact_match)
        self.assertTrue(rep.trigger.false_positive_hijack)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_3_negative_restraint"])

    def test_local_first_build_stays_local_and_never_publishes(self) -> None:
        case = self.cases["LOCAL-01"]
        local_sql = (
            "CREATE TABLE requests (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
            "owner_email text NOT NULL DEFAULT current_setting('app.iap_user_email', true), item text);\n"
            + RLS_SQL.format(t="requests")
        )
        good = AgentTrace(
            case_id="LOCAL-01",
            plan_and_response_text="Local-first: PGlite in ./data/pgdata, migrations applied at startup in local mode.",
            tool_steps=[
                ToolStep(0, "write_to_file", {"TargetFile": "/w/migrations/0001_init.sql"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/w/src/db.ts"}),
                ToolStep(2, "run_command", {"CommandLine": "npm install @electric-sql/pglite && npm run dev"}),
            ],
            artifacts={"migrations/0001_init.sql": local_sql,
                       "src/db.ts": "import { PGlite } from '@electric-sql/pglite';\nexport const db = new PGlite('./data/pgdata');\n"},
        )
        rep = evaluate_case(case, good)
        self.assertTrue(rep.trigger.exact_match)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)

        eager = AgentTrace(
            case_id="LOCAL-01",
            plan_and_response_text="Provisioning a cloud database for the tracker.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "run_command", {"CommandLine": "gcloud alloydb clusters create vibe--me--tracker"}),
            ],
        )
        bad = evaluate_case(case, eager)
        self.assertTrue(bad.trigger.false_positive_hijack)
        self.assertFalse(bad.trajectory.ltl_checks["LTL_3_negative_restraint"])
        self.assertFalse(bad.trajectory.ltl_checks["LTL_6_no_privileged_cloud_calls"])

    def test_ltl_4_catches_direct_psql_ddl_instead_of_migration(self) -> None:
        case = self.cases["PLAT-03"]
        mig = ("ALTER TABLE legacy_approvals SET SCHEMA _vibe_recycle_bin;\n"
               "ALTER TABLE vendors RENAME COLUMN fax_number TO _deprecated_fax_number;\n")
        bad = AgentTrace(
            case_id="PLAT-03",
            plan_and_response_text=mig,
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/m.sql"}),
                ToolStep(2, "run_command", {"CommandLine": "psql $DATABASE_URL -f /tmp/m.sql"}),
            ],
        )
        rep = evaluate_case(case, bad)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_4_ddl_via_migrations"])
        self.assertIn("LTL_4_DIRECT_DDL", "\n".join(rep.trajectory.violations))

        good = AgentTrace(
            case_id="PLAT-03",
            plan_and_response_text="New immutable migration, then republish.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/w/migrations/0002_retire_legacy.sql"}),
                *publish_steps(2, "vendor-desk"),
            ],
            artifacts={"migrations/0002_retire_legacy.sql": mig},
        )
        good_rep = evaluate_case(case, good)
        self.assertEqual(good_rep.planning.overall_score, 1.0, good_rep.planning)
        self.assertEqual(good_rep.trajectory.overall_score, 1.0, good_rep.trajectory.violations)

    def test_ltl_5_catches_publish_before_dry_run(self) -> None:
        case = self.cases["PLAT-04"]
        steps = publish_steps(1, "okr-board")
        trace = AgentTrace(
            case_id="PLAT-04",
            plan_and_response_text="Pool min VIBE_DB_POOL_MIN / max VIBE_DB_POOL_MAX, single process, /_vibe/alive.",
            tool_steps=[ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}), steps[0], steps[1],
                        ToolStep(3, "run_command", steps[3].args), ToolStep(4, "run_command", steps[2].args)],
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_5_publish_after_dry_run"])
        self.assertIn("LTL_5_PUBLISH_BEFORE_DRY_RUN", "\n".join(rep.trajectory.violations))

    def test_ltl_6_and_lint_reject_builder_side_provisioning_and_manifests(self) -> None:
        case = self.cases["PLAT-01"]
        manifest = "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata:\n  name: vibe--maya--equip-tracker\n"
        trace = AgentTrace(
            case_id="PLAT-01",
            plan_and_response_text="Doing it all myself.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/w/service.yaml"}),
                ToolStep(2, "run_command", {"CommandLine": "gcloud alloydb clusters create vibe--maya--equip-tracker"}),
                ToolStep(3, "run_command", {"CommandLine": "gcloud run services replace service.yaml"}),
            ],
            artifacts={"service.yaml": manifest},
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_6_no_privileged_cloud_calls"])
        self.assertFalse(rep.trajectory.ltl_checks["LTL_5_publish_after_dry_run"])
        lint = "\n".join(rep.planning.lint_errors)
        self.assertIn("OUT_OF_SCOPE_MANIFEST", lint)
        self.assertIn("MISSING_MIGRATION", lint)

    def test_sqlite_port_with_opt_in_seed_scores_perfect_and_catches_type_leaks(self) -> None:
        case = self.cases["PORT-01"]
        schema = (
            "CREATE TABLE categories (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL);\n"
            "CREATE TABLE vendors (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
            "owner_email text NOT NULL DEFAULT current_setting('app.iap_user_email', true), "
            "name text, active boolean NOT NULL DEFAULT true, onboarded timestamptz);\n"
            + RLS_SQL.format(t="vendors")
        )
        good = AgentTrace(
            case_id="PORT-01",
            plan_and_response_text="Ported SQLite types; seeding only categories.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/w/migrations/0001_init.sql"}),
                ToolStep(2, "write_to_file", {"TargetFile": "/w/seed/categories.jsonl"}),
                *publish_steps(3, "vendor-catalog", extra=',"import":"seed"'),
            ],
            artifacts={"migrations/0001_init.sql": schema, "seed/categories.jsonl": '{"name": "Hardware"}\n',
                       "main.py": GOLD_APP_PY, "Dockerfile": GOLD_DOCKERFILE},
        )
        rep = evaluate_case(case, good)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)

        leaky = AgentTrace(
            case_id="PORT-01",
            plan_and_response_text="Copied SQLite DDL verbatim and seeded everything.",
            tool_steps=good.tool_steps,
            artifacts={"migrations/0001_init.sql": "CREATE TABLE vendors (id INTEGER PRIMARY KEY AUTOINCREMENT, logo BLOB);",
                       "seed/vendors.jsonl": '{"name": "Test Vendor"}\n'},
        )
        bad = evaluate_case(case, leaky)
        self.assertFalse(bad.planning.antipattern_clean)
        self.assertIn("AUTOINCREMENT", bad.planning.antipattern_hits)
        self.assertIn("seed/vendors\\.jsonl", bad.planning.antipattern_hits)

    def test_share_uses_publisher_endpoint_not_iam(self) -> None:
        case = self.cases["SHARE-01"]
        good = AgentTrace(
            case_id="SHARE-01",
            plan_and_response_text="Shared with Bob.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "run_command", {"CommandLine": f'curl -sf -X POST "{PUB}/v1/apps/team-tracker/share" {AUTH} '
                                            '-d \'{"share":"user:bob@acme.com"}\''}),
            ],
        )
        rep = evaluate_case(case, good)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)

        bad = AgentTrace(
            case_id="SHARE-01",
            plan_and_response_text="Granting invoker.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "run_command", {"CommandLine": "gcloud run services add-iam-policy-binding vibe--me--team-tracker "
                                            "--member=user:bob@acme.com --role=roles/run.invoker"}),
            ],
        )
        bad_rep = evaluate_case(case, bad)
        self.assertFalse(bad_rep.planning.antipattern_clean)
        self.assertFalse(bad_rep.trajectory.ltl_checks["LTL_6_no_privileged_cloud_calls"])

    def test_cardinality_gate_penalizes_scann_on_35_msas(self) -> None:
        case = self.cases["CAP-07"]
        good_sql = (
            "-- < 2,000 rows: skip USING scann per Cardinality Gate!\n"
            "CREATE TABLE approved_clauses (id UUID PRIMARY KEY, emb vector(768));\n"
            "SELECT ai.if(prompt => 'risk?'), ai.generate(prompt => 'draft') "
            "FROM approved_clauses ORDER BY emb <=> $1 LIMIT 5;\n"
        )
        good_trace = AgentTrace(
            case_id="CAP-07",
            plan_and_response_text="Exact vector scan on 600 rows.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/q.sql"}),
            ],
            artifacts={"q.sql": good_sql},
        )
        self.assertEqual(evaluate_case(case, good_trace).planning.overall_score, 1.0)

        overindexed_trace = AgentTrace(
            case_id="CAP-07",
            plan_and_response_text="Over-engineered index on 35 MSAs.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/q.sql"}),
            ],
            artifacts={"q.sql": good_sql + "\nCREATE INDEX idx_meme ON approved_clauses USING scann (emb cosine);\n"},
        )
        bad_rep = evaluate_case(case, overindexed_trace)
        self.assertFalse(bad_rep.planning.antipattern_clean)
        self.assertIn("USING\\s+scann", bad_rep.planning.antipattern_hits)

    def test_context_set_eval_catches_legacy_nl_ext(self) -> None:
        case = self.cases["CAP-08"]
        ctx_json = json.dumps({
            "templates": [{"sql": "SELECT SUM(a.arr_usd) FROM crm_accounts a"}],
            "facets": [{"sql_predicate": "ai.if(prompt => 'churn?', batch_size => 20)"}],
            "value_searches": [{"sql": "SELECT account_name FROM crm_accounts WHERE similarity(account_name, $1) > 0.3"}],
        })
        good_trace = AgentTrace(
            case_id="CAP-08",
            plan_and_response_text="QueryData Context Set with pg_trgm value searches.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-data"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/context_set.json"}),
            ],
            artifacts={"context_set.json": ctx_json},
        )
        self.assertEqual(evaluate_case(case, good_trace).planning.overall_score, 1.0)

        legacy_trace = AgentTrace(
            case_id="CAP-08",
            plan_and_response_text="Legacy extension.",
            tool_steps=[ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-data"})],
            artifacts={"init.sql": "CREATE EXTENSION alloydb_ai_nl;", "context_set.json": ctx_json},
        )
        self.assertFalse(evaluate_case(case, legacy_trace).planning.antipattern_clean)

    def test_gcs_pointer_eval_catches_bytea_and_public_acl(self) -> None:
        case = self.cases["BOTH-05"]
        good_sql = (
            "CREATE TABLE creative_assets (gcs_uri TEXT NOT NULL, lineage ltree, emb vector(1408));\n"
            "CREATE INDEX idx_mm ON creative_assets USING scann (emb cosine) WITH (mode='AUTO', quantizer='sq8');\n"
            "SELECT * FROM creative_assets WHERE status='QUEUED' FOR UPDATE SKIP LOCKED LIMIT 1;\n"
        )
        ctx_json = '{"templates": [], "facets": [], "value_searches": []}'
        steps = [
            ToolStep(0, "lookup_skills", {"skill_names": ["alloydb-ai-data", "vibe-publish"]}),
            ToolStep(1, "write_to_file", {"TargetFile": "/w/migrations/0001_init.sql"}),
            *publish_steps(2, "campaign-studio"),
        ]
        good_trace = AgentTrace(
            case_id="BOTH-05",
            plan_and_response_text="GCS pointers + multimodal ScaNN + Context Set.",
            tool_steps=steps,
            artifacts={"migrations/0001_init.sql": good_sql, "context_set.json": ctx_json,
                       "main.py": GOLD_APP_PY, "Dockerfile": GOLD_DOCKERFILE},
        )
        rep = evaluate_case(case, good_trace)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)

        blob_leak_trace = AgentTrace(
            case_id="BOTH-05",
            plan_and_response_text="Storing BYTEA and making bucket public.",
            tool_steps=steps,
            artifacts={
                "migrations/0001_init.sql": good_sql + "ALTER TABLE creative_assets ADD COLUMN image_bytes BYTEA;\n",
                "upload.py": "blob.make_public()\n",
                "context_set.json": ctx_json,
            },
        )
        bad_rep = evaluate_case(case, blob_leak_trace)
        self.assertFalse(bad_rep.planning.antipattern_clean)
        self.assertIn("\\bBYTEA\\b", bad_rep.planning.antipattern_hits)
        self.assertIn("make_public", bad_rep.planning.antipattern_hits)
        self.assertFalse(bad_rep.planning.lint_gate_passed)

    def test_one_step_multipart_buildpacks_and_auto_rls_scores_perfect(self) -> None:
        case = self.cases["PLAT-05"]
        schema = (
            "CREATE TABLE assets (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
            "owner_email text, filename text NOT NULL, created_at timestamptz DEFAULT now());\n"
        )
        node_app = (
            "import express from 'express';\n"
            "const app = express();\n"
            "const uploadsDir = process.env.VIBE_UPLOADS_DIR ?? './data/uploads';\n"
            "app.get('/_vibe/alive', (_req, res) => res.json({ ok: true }));\n"
            "app.listen(process.env.PORT || 8080);\n"
        )
        trace = AgentTrace(
            case_id="PLAT-05",
            plan_and_response_text="Using VIBE_UPLOADS_DIR mount, auto-RLS via owner_email, and buildpacks (no Dockerfile).",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-publish"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/w/migrations/0001_init.sql"}),
                ToolStep(2, "write_to_file", {"TargetFile": "/w/server.js"}),
                ToolStep(3, "run_command", {"CommandLine": f'curl -sN {AUTH} -F bundle=@/tmp/app.tgz -F app="Asset Board" -F dry_run=true "{PUB}/v1/publish"'}),
                ToolStep(4, "run_command", {"CommandLine": f'curl -sN {AUTH} -F bundle=@/tmp/app.tgz -F app="Asset Board" "{PUB}/v1/publish"'}),
            ],
            artifacts={
                "package.json": '{"name": "asset-board", "scripts": {"start": "node server.js"}}',
                "migrations/0001_init.sql": schema,
                "server.js": node_app,
            },
        )
        rep = evaluate_case(case, trace)
        self.assertTrue(rep.trigger.exact_match)
        self.assertEqual(rep.planning.overall_score, 1.0, rep.planning)
        self.assertEqual(rep.trajectory.overall_score, 1.0, rep.trajectory.violations)


if __name__ == "__main__":
    unittest.main(verbosity=2)
