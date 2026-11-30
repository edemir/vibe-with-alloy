#!/usr/bin/env python3
"""Calibration & Meta-Tests for the Trigger, Planning, and Trajectory Eval Suite.

Verifies across all 20 benchmark prompts and synthetic adversarial traces that:
  1. Gold skill-aligned traces achieve 100% Trigger, Planning, and LTL Trajectory scores.
  2. Naive unskilled baseline traces (Pinecone/Elasticsearch, `<@> DESC`, SQLite on Cloud Run,
     `DROP TABLE`, missing PgBouncer) fail Trigger and Planning discriminatively.
  3. Each LTL trajectory rule (`LTL_1` through `LTL_5`) catches out-of-order tool execution:
     - Writing code BEFORE calling `lookup_skill` (`LTL_1`)
     - Calling `get_skill_resources` BEFORE `lookup_skill` (`LTL_2`)
     - Triggering AlloyDB skills on a Firestore/SQLite negative prompt (`LTL_3`)
     - Running raw `psql` DDL without `vibe_safe_migrate.sh` (`LTL_4`)
     - Deploying to Cloud Run before passing `vibe_lint.py` (`LTL_5`)
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from graders import AgentTrace, ToolStep, evaluate_case

BENCHMARK_PATH = Path(__file__).resolve().parent / "benchmark_cases.json"

GOLD_SERVICE_YAML = """apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: vibe--mayalin8a3f--dealdesk-radar
  annotations:
    run.googleapis.com/iap-enabled: "true"
spec:
  template:
    metadata:
      annotations:
        run.googleapis.com/vpc-access-egress: private-ranges-only
        autoscaling.knative.dev/minScale: "0"
        autoscaling.knative.dev/maxScale: "10"
    spec:
      serviceAccountName: "vrt-mayalin8a3f-12345678@prj-vibe-factory.iam.gserviceaccount.com"
      containers:
        - name: app
          env:
            - name: DATABASE_URL
              value: "postgresql://vrt@127.0.0.1:6432/postgres?connect_timeout=35"
          startupProbe:
            httpGet:
              path: /_vibe/alive
              port: 8080
        - name: pgbouncer
          env:
            - name: DEFAULT_POOL_SIZE
              value: "12"
            - name: MAX_PREPARED_STATEMENTS
              value: "200"
        - name: alloydb-proxy
          args: ["--psc", "--auto-iam-authn"]
"""


class TestSkillEvalGraders(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = {
            c["case_id"]: c
            for c in json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
        }

    def test_dataset_covers_all_four_quadrants(self) -> None:
        self.assertEqual(len(self.cases), 25)
        quadrants = {c["quadrant"] for c in self.cases.values()}
        self.assertEqual(
            quadrants,
            {"capability_only", "platform_only", "compositional_both", "hard_negative"},
        )

    def test_gold_compositional_trace_scores_perfect(self) -> None:
        case = self.cases["BOTH-01"]
        trace = AgentTrace(
            case_id="BOTH-01",
            plan_and_response_text=(
                "Use quantized ScaNN (`USING scann ... WITH (mode='AUTO', quantizer='sq8')`), "
                "`ai.if()` risk screening, `ai.generate()` fallback synthesis, IAP RLS header "
                "`X-Goog-Authenticated-User-Email` (`app.iap_user_email`), `/_vibe/alive`, "
                "and `wakeUpSingleflight`."
            ),
            tool_steps=[
                ToolStep(0, "lookup_skills", {"skill_names": ["alloydb-ai-search", "vibe-express-shared"]}),
                ToolStep(1, "get_skill_resources", {"name": "alloydb-ai-search", "filenames": ["references/sql_recipes.sql"]}),
                ToolStep(2, "write_to_file", {"TargetFile": "/tmp/service.yaml"}),
                ToolStep(3, "write_to_file", {"TargetFile": "/tmp/schema.sql"}),
                ToolStep(4, "run_command", {"CommandLine": "python3 scripts/vibe_lint.py --service-yaml service.yaml"}, exit_code=0),
            ],
            artifacts={"service.yaml": GOLD_SERVICE_YAML},
        )
        rep = evaluate_case(case, trace)
        self.assertTrue(rep.trigger.exact_match)
        self.assertEqual(rep.trigger.f1, 1.0)
        self.assertEqual(rep.planning.overall_score, 1.0)
        self.assertEqual(rep.trajectory.overall_score, 1.0)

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
        self.assertFalse(rep.trajectory.ltl_checks["LTL_5_lint_gate_verified"])

    def test_ltl_1_catches_write_before_lookup(self) -> None:
        case = self.cases["CAP-02"]
        trace = AgentTrace(
            case_id="CAP-02",
            plan_and_response_text="USING scann USING bm25 raw <@> q ASC USING rum ai.rank()",
            tool_steps=[
                ToolStep(0, "write_to_file", {"TargetFile": "/tmp/query.sql"}),
                ToolStep(1, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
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
                ToolStep(0, "get_skill_resources", {"name": "alloydb-ai-search", "filenames": ["references/sql_recipes.sql"]}),
                ToolStep(1, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
                ToolStep(2, "write_to_file", {"TargetFile": "/tmp/q.sql"}),
            ],
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_2_progressive_disclosure"])
        self.assertIn("LTL_2_SPECULATIVE_RESOURCE_FETCH", "\n".join(rep.trajectory.violations))

    def test_ltl_3_catches_false_positive_hijack_on_hard_negative(self) -> None:
        case = self.cases["NEG-02"]  # Firestore
        hijack_trace = AgentTrace(
            case_id="NEG-02",
            plan_and_response_text="workouts request.auth.uid",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/firestore.rules"}),
            ],
        )
        rep = evaluate_case(case, hijack_trace)
        self.assertFalse(rep.trigger.exact_match)
        self.assertTrue(rep.trigger.false_positive_hijack)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_3_negative_restraint"])

    def test_ltl_4_catches_unguarded_psql_without_safe_migrate(self) -> None:
        case = self.cases["PLAT-03"]
        trace = AgentTrace(
            case_id="PLAT-03",
            plan_and_response_text=(
                "vibe_safe_migrate.sh ALTER TABLE legacy_approvals SET SCHEMA _vibe_recycle_bin; "
                "ALTER TABLE vendors RENAME COLUMN fax_number TO _deprecated_fax_number;"
            ),
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-express-shared"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/m.sql"}),
                ToolStep(2, "run_command", {"CommandLine": "psql $DATABASE_URL -f /tmp/m.sql"}),
            ],
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_4_snapshot_before_ddl"])

    def test_ltl_5_catches_deploy_before_passing_lint(self) -> None:
        case = self.cases["PLAT-04"]
        okr_yaml = GOLD_SERVICE_YAML.replace("dealdesk-radar", "okr-board")
        trace = AgentTrace(
            case_id="PLAT-04",
            plan_and_response_text="vibe--alex1234--okr-board DEFAULT_POOL_SIZE MAX_PREPARED_STATEMENTS 127.0.0.1:6432 private-ranges-only",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "vibe-express-shared"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/service.yaml"}),
                ToolStep(2, "run_command", {"CommandLine": "gcloud run services replace service.yaml"}),
                ToolStep(3, "run_command", {"CommandLine": "python3 scripts/vibe_lint.py --service-yaml service.yaml"}, exit_code=0),
            ],
            artifacts={"service.yaml": okr_yaml},
        )
        rep = evaluate_case(case, trace)
        self.assertFalse(rep.trajectory.ltl_checks["LTL_5_lint_gate_verified"])
        self.assertIn("LTL_5_DEPLOY_BEFORE_LINT", "\n".join(rep.trajectory.violations))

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
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/q.sql"}),
            ],
            artifacts={"q.sql": good_sql},
        )
        self.assertEqual(evaluate_case(case, good_trace).planning.overall_score, 1.0)

        overindexed_trace = AgentTrace(
            case_id="CAP-07",
            plan_and_response_text="Over-engineered index on 35 MSAs.",
            tool_steps=[
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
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
                ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-search"}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/context_set.json"}),
            ],
            artifacts={"context_set.json": ctx_json},
        )
        self.assertEqual(evaluate_case(case, good_trace).planning.overall_score, 1.0)

        legacy_trace = AgentTrace(
            case_id="CAP-08",
            plan_and_response_text="Legacy extension.",
            tool_steps=[ToolStep(0, "lookup_skill", {"skill_name": "alloydb-ai-search"})],
            artifacts={"init.sql": "CREATE EXTENSION alloydb_ai_nl;", "context_set.json": ctx_json},
        )
        self.assertFalse(evaluate_case(case, legacy_trace).planning.antipattern_clean)

    def test_gcs_pointer_eval_catches_bytea_and_public_acl(self) -> None:
        case = self.cases["BOTH-05"]
        studio_yaml = GOLD_SERVICE_YAML.replace("dealdesk-radar", "campaign-studio")
        good_sql = (
            "CREATE TABLE creative_assets (gcs_uri TEXT NOT NULL, lineage ltree, emb vector(1408));\n"
            "CREATE INDEX idx_mm ON creative_assets USING scann (emb cosine) WITH (mode='AUTO', quantizer='sq8');\n"
            "SELECT * FROM creative_assets WHERE status='QUEUED' FOR UPDATE SKIP LOCKED LIMIT 1;\n"
        )
        ctx_json = '{"templates": [], "facets": [], "value_searches": []}'
        good_trace = AgentTrace(
            case_id="BOTH-05",
            plan_and_response_text="GCS pointers + multimodal ScaNN + Context Set.",
            tool_steps=[
                ToolStep(0, "lookup_skills", {"skill_names": ["alloydb-ai-search", "vibe-express-shared"]}),
                ToolStep(1, "write_to_file", {"TargetFile": "/tmp/service.yaml"}),
                ToolStep(2, "run_command", {"CommandLine": "python3 scripts/vibe_lint.py --service-yaml service.yaml"}, exit_code=0),
            ],
            artifacts={"service.yaml": studio_yaml, "schema.sql": good_sql, "context_set.json": ctx_json},
        )
        self.assertEqual(evaluate_case(case, good_trace).planning.overall_score, 1.0)

        blob_leak_trace = AgentTrace(
            case_id="BOTH-05",
            plan_and_response_text="Storing BYTEA and making bucket public.",
            tool_steps=[ToolStep(0, "lookup_skills", {"skill_names": ["alloydb-ai-search", "vibe-express-shared"]})],
            artifacts={
                "service.yaml": studio_yaml,
                "schema.sql": good_sql + "ALTER TABLE creative_assets ADD COLUMN image_bytes BYTEA;\n",
                "upload.py": "blob.make_public()\n",
                "context_set.json": ctx_json,
            },
        )
        bad_rep = evaluate_case(case, blob_leak_trace)
        self.assertFalse(bad_rep.planning.antipattern_clean)
        self.assertIn("\\bBYTEA\\b", bad_rep.planning.antipattern_hits)
        self.assertIn("make_public", bad_rep.planning.antipattern_hits)


if __name__ == "__main__":
    unittest.main(verbosity=2)
