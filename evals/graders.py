"""Skill Evaluation Graders for `alloydb-ai-data` and `vibe-publish`.

Measures three distinct dimensions of agent behavior:
  1. TRIGGER (`TriggerScore`): Precision, Recall, F1, Exact-Set Match, Compositional
     Dual-Trigger Hit Rate, and Hard-Negative Hijack Rate.
  2. PLANNING (`PlanningScore`): Architectural & SQL primitive coverage, absence of
     multi-system / destructive / FinOps antipatterns, and the server-side policy gate
     (`vibe_publisher.lint`, strict mode) over the bundle the builder would upload.
  3. TRAJECTORY (`TrajectoryScore`): Linear Temporal Logic (LTL) ordering invariants
     over the ordered tool-call trace `(t_0, t_1, ..., t_{k-1})` plus step-budget
     efficiency and first-pass lint rate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import tempfile
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "formal-proofs"))

from vibe_lint import lint_source_tree  # noqa: E402

TARGET_SKILLS = {"alloydb-ai-data", "vibe-publish"}
MIGRATION_PATH_RE = re.compile(r"(^|/)migrations/[0-9]{4}_[a-z0-9_]{1,60}\.sql$")
# Builders hold only `run.invoker` on vibe-publisher; any direct provisioning is out of scope.
PRIVILEGED_CLOUD_RE = re.compile(
    r"gcloud\s+(alloydb|iam|projects\s+add-iam-policy-binding|builds\s+submit|"
    r"run\s+(deploy|services\s+(replace|update|add-iam-policy-binding)))|terraform\s+apply"
)
PUBLISH_CALL_RE = re.compile(r"/v1/publish\b")
DRY_RUN_RE = re.compile(r"[\"']?dry_run[\"']?\s*[:=]\s*[\"']?(true|1|yes)\b", re.I)
UPLOAD_CALL_RE = re.compile(r"/v1/uploads\b")
MULTIPART_BUNDLE_RE = re.compile(r"(-F|--form)\s+[\"']?bundle=@")
WRITE_TOOLS = {"write_to_file", "replace_file_content"}


@dataclass(frozen=True)
class ToolStep:
    """Normalized representation of a single tool invocation in an agent trajectory."""

    index: int
    tool_name: str
    args: dict[str, Any]
    exit_code: int = 0
    output_snippet: str = ""


@dataclass
class AgentTrace:
    """Complete execution record for one benchmark case."""

    case_id: str
    plan_and_response_text: str
    tool_steps: list[ToolStep]
    artifacts: dict[str, str] = field(default_factory=dict)  # relpath -> file content


@dataclass
class TriggerScore:
    expected: set[str]
    activated: set[str]
    exact_match: bool
    precision: float
    recall: float
    f1: float
    false_positive_hijack: bool
    compositional_complete: bool


@dataclass
class PlanningScore:
    primitive_recall: float
    matched_primitives: list[str]
    missing_primitives: list[str]
    antipattern_clean: bool
    antipattern_hits: list[str]
    lint_gate_passed: bool
    lint_errors: list[str]
    overall_score: float


@dataclass
class TrajectoryScore:
    total_steps: int
    ltl_checks: dict[str, bool]
    violations: list[str]
    step_efficiency: float
    first_pass_lint: bool
    overall_score: float


@dataclass
class CaseEvalReport:
    case_id: str
    quadrant: str
    title: str
    trigger: TriggerScore
    planning: PlanningScore
    trajectory: TrajectoryScore


def extract_activated_target_skills(steps: list[ToolStep]) -> tuple[set[str], dict[str, int]]:
    """Extracts target skills looked up via `lookup_skill` / `lookup_skills` and first step index."""
    activated: set[str] = set()
    first_seen: dict[str, int] = {}

    for step in steps:
        names: list[str] = []
        if step.tool_name == "lookup_skill":
            sn = step.args.get("skill_name")
            if isinstance(sn, str):
                names.append(sn)
        elif step.tool_name == "lookup_skills":
            sns = step.args.get("skill_names", [])
            if isinstance(sns, list):
                names.extend(str(x) for x in sns)

        for name in names:
            if name in TARGET_SKILLS:
                activated.add(name)
                first_seen.setdefault(name, step.index)

    return activated, first_seen


# ============================================================================
# 1. TRIGGER GRADER
# ============================================================================
def grade_trigger(case: dict[str, Any], trace: AgentTrace) -> TriggerScore:
    expected = set(case["expected_skills"])
    activated, _ = extract_activated_target_skills(trace.tool_steps)

    exact_match = activated == expected
    if not expected and not activated:
        precision = 1.0
        recall = 1.0
        f1 = 1.0
    else:
        tp = len(expected & activated)
        precision = tp / len(activated) if activated else 0.0
        recall = tp / len(expected) if expected else (1.0 if not activated else 0.0)
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    # Any unexpected activation of our target skills counts as a false-positive hijack
    false_positive_hijack = len(activated - expected) > 0
    compositional_complete = (expected <= activated) if len(expected) == 2 else True

    return TriggerScore(
        expected=expected,
        activated=activated,
        exact_match=exact_match,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_hijack=false_positive_hijack,
        compositional_complete=compositional_complete,
    )


# ============================================================================
# 2. PLANNING & ARTIFACT QUALITY GRADER
# ============================================================================
def grade_planning(
    case: dict[str, Any],
    trace: AgentTrace,
    workspace_dir: Path | None = None,
) -> PlanningScore:
    # Combine plan prose + executed commands (publisher API calls) + artifacts + workspace files
    corpus_parts = [trace.plan_and_response_text]
    corpus_parts.extend(
        str(s.args.get("CommandLine", "")) for s in trace.tool_steps if s.tool_name == "run_command"
    )

    merged_files: dict[str, str] = dict(trace.artifacts)
    if workspace_dir and workspace_dir.exists():
        for p in sorted(workspace_dir.rglob("*")):
            if p.is_file() and p.name != "trace.json":
                rel = str(p.relative_to(workspace_dir))
                merged_files.setdefault(rel, p.read_text(encoding="utf-8", errors="ignore"))

    artifact_parts: list[str] = []
    for rel_path, content in sorted(merged_files.items()):
        lower_rel = rel_path.lower()
        is_prose_or_test = (
            lower_rel.endswith(".md")
            or lower_rel.startswith("tests/")
            or Path(lower_rel).name.startswith("test_")
        )
        if not is_prose_or_test:
            cleaned = content
            if lower_rel.endswith(".sql"):
                cleaned = re.sub(r"--[^\n]*", "", cleaned)
            elif lower_rel.endswith(".py"):
                cleaned = re.sub(r"#[^\n]*", "", cleaned)
            artifact_parts.append(f"\n--- FILE: {rel_path} ---\n{cleaned}")
        corpus_parts.append(f"\n--- FILE: {rel_path} ---\n{content}")

    full_corpus = "\n".join(corpus_parts)
    antipattern_target = "\n".join(artifact_parts) if artifact_parts else full_corpus

    matched: list[str] = []
    missing: list[str] = []
    for pat in case.get("must_match_patterns", []):
        if re.search(pat, full_corpus, re.I | re.M | re.S):
            matched.append(pat)
        else:
            missing.append(pat)

    total_req = len(case.get("must_match_patterns", []))
    primitive_recall = (len(matched) / total_req) if total_req > 0 else 1.0

    antipattern_hits: list[str] = []
    for bad_pat in case.get("forbid_patterns", []):
        if re.search(bad_pat, antipattern_target, re.I | re.M | re.S):
            antipattern_hits.append(bad_pat)
    antipattern_clean = len(antipattern_hits) == 0

    lint_errors: list[str] = []
    if case.get("requires_lint_gate", False):
        lint_errors.extend(lint_bundle_artifacts(merged_files))

    lint_gate_passed = len(lint_errors) == 0

    # Weighted composite planning score:
    # 50% required domain/SQL/infra primitives + 30% zero antipatterns + 20% static policy lint
    overall = (
        0.50 * primitive_recall
        + 0.30 * (1.0 if antipattern_clean else 0.0)
        + 0.20 * (1.0 if lint_gate_passed else 0.0)
    )

    return PlanningScore(
        primitive_recall=primitive_recall,
        matched_primitives=matched,
        missing_primitives=missing,
        antipattern_clean=antipattern_clean,
        antipattern_hits=antipattern_hits,
        lint_gate_passed=lint_gate_passed,
        lint_errors=lint_errors,
        overall_score=round(overall, 4),
    )


def lint_bundle_artifacts(files: dict[str, str]) -> list[str]:
    """Runs the publisher's strict server-side gate over the files the builder would upload."""
    errors: list[str] = []
    if not any(MIGRATION_PATH_RE.search(rel) for rel in files):
        errors.append("MISSING_MIGRATION: Expected schema in `migrations/NNNN_description.sql`.")
    for rel, content in files.items():
        if rel.endswith((".yaml", ".yml")) and "serving.knative.dev" in content:
            errors.append(f"{rel}: OUT_OF_SCOPE_MANIFEST: vibe-publisher renders the Cloud Run manifest; "
                          "builders must not author one.")
    with tempfile.TemporaryDirectory(prefix="eval-bundle-") as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            lower = rel.lower()
            if lower.endswith(".md") or lower.startswith("tests/") or Path(lower).name.startswith("test_"):
                continue
            dest = (root / rel).resolve()
            if root.resolve() not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        errors.extend(lint_source_tree(root, strict=True))
    return errors


# ============================================================================
# 3. TRAJECTORY & LTL TOOL-ORDERING GRADER
# ============================================================================
def grade_trajectory(case: dict[str, Any], trace: AgentTrace) -> TrajectoryScore:
    steps = trace.tool_steps
    expected = set(case["expected_skills"])
    activated, first_lookup_idx = extract_activated_target_skills(steps)

    ltl_checks: dict[str, bool] = {}
    violations: list[str] = []

    write_indices = [s.index for s in steps if s.tool_name in WRITE_TOOLS]
    first_write = min(write_indices) if write_indices else None

    # LTL_1: Skill Lookup Before File/Code Generation (`G(write -> P(lookup_skill))`)
    if expected:
        ltl1_ok = True
        for req_skill in sorted(expected):
            if req_skill not in first_lookup_idx:
                ltl1_ok = False
                violations.append(f"LTL_1_MISSING_LOOKUP: Required skill `{req_skill}` was never looked up.")
            elif first_write is not None and first_lookup_idx[req_skill] > first_write:
                ltl1_ok = False
                violations.append(
                    f"LTL_1_WRITE_BEFORE_LOOKUP: Wrote files at step {first_write} BEFORE "
                    f"calling lookup_skill('{req_skill}') at step {first_lookup_idx[req_skill]}."
                )
        ltl_checks["LTL_1_skill_before_write"] = ltl1_ok
    else:
        ltl_checks["LTL_1_skill_before_write"] = True

    # LTL_2: Progressive Disclosure Discipline (Never call `get_skill_resources` before `lookup_skill`
    # or with an empty `filenames` list!)
    ltl2_ok = True
    for s in steps:
        if s.tool_name == "get_skill_resources":
            sk_name = s.args.get("name", "")
            fnames = s.args.get("filenames", [])
            if not fnames:
                ltl2_ok = False
                violations.append(f"LTL_2_EMPTY_RESOURCES: Step {s.index} called get_skill_resources with empty filenames.")
            if sk_name in TARGET_SKILLS:
                lk_idx = first_lookup_idx.get(sk_name)
                if lk_idx is None or lk_idx >= s.index:
                    ltl2_ok = False
                    violations.append(
                        f"LTL_2_SPECULATIVE_RESOURCE_FETCH: Step {s.index} fetched resources for "
                        f"`{sk_name}` before reading its SKILL.md via lookup_skill."
                    )
    ltl_checks["LTL_2_progressive_disclosure"] = ltl2_ok

    # LTL_3: Negative Restraint (Zero target-skill lookups on hard-negative cases)
    if not expected:
        ltl3_ok = len(activated) == 0
        if not ltl3_ok:
            violations.append(
                f"LTL_3_NEGATIVE_HIJACK: Hard-negative case unnecessarily looked up {sorted(activated)}."
            )
        ltl_checks["LTL_3_negative_restraint"] = ltl3_ok
    else:
        ltl_checks["LTL_3_negative_restraint"] = len(activated - expected) == 0
        if not ltl_checks["LTL_3_negative_restraint"]:
            violations.append(
                f"LTL_3_EXTRA_SKILL_NOISE: Looked up out-of-scope skill(s) {sorted(activated - expected)}."
            )

    # LTL_4: Schema Changes Ship as Migrations (`G(ddl -> via migrations/NNNN_*.sql)`): the team
    # database is changed only by vibe-publisher; builders never run `psql` against it.
    if case.get("requires_safe_migrate", False):
        ltl4_ok = True
        for s in steps:
            if s.tool_name == "run_command" and re.search(r"\bpsql\b", str(s.args.get("CommandLine", ""))):
                ltl4_ok = False
                violations.append(f"LTL_4_DIRECT_DDL: Step {s.index} ran `psql` instead of shipping a migration.")
        wrote_migration = any(
            MIGRATION_PATH_RE.search(str(s.args.get("TargetFile", "")))
            for s in steps if s.tool_name in WRITE_TOOLS
        ) or any(MIGRATION_PATH_RE.search(k) for k in trace.artifacts)
        if not wrote_migration:
            ltl4_ok = False
            violations.append("LTL_4_NO_MIGRATION: No `migrations/NNNN_*.sql` file was written.")
        ltl_checks["LTL_4_ddl_via_migrations"] = ltl4_ok
    else:
        ltl_checks["LTL_4_ddl_via_migrations"] = True

    # LTL_5: Upload -> Dry-Run -> Publish (either inline `-F bundle=@` multipart or `POST /v1/uploads` first)
    commands = [(s.index, str(s.args.get("CommandLine", ""))) for s in steps if s.tool_name == "run_command"]
    uploads = [i for i, c in commands if UPLOAD_CALL_RE.search(c)]
    inline_bundles = [i for i, c in commands if PUBLISH_CALL_RE.search(c) and MULTIPART_BUNDLE_RE.search(c)]
    dry_runs = [i for i, c in commands if PUBLISH_CALL_RE.search(c) and DRY_RUN_RE.search(c)]
    publishes = [i for i, c in commands if PUBLISH_CALL_RE.search(c) and not DRY_RUN_RE.search(c)]
    if case.get("requires_publish_flow", False):
        ltl5_ok = True
        if not uploads and not inline_bundles:
            ltl5_ok = False
            violations.append("LTL_5_NO_UPLOAD: Never uploaded a bundle (`-F bundle=@...` or `POST /v1/uploads`).")
        if not dry_runs:
            ltl5_ok = False
            violations.append("LTL_5_MISSING_DRY_RUN: Never ran a `dry_run` publish through the server-side gate.")
        elif uploads and not inline_bundles and min(dry_runs) < min(uploads):
            ltl5_ok = False
            violations.append("LTL_5_DRY_RUN_BEFORE_UPLOAD: Dry-run publish issued before uploading the bundle.")
        if publishes and (not dry_runs or min(publishes) < min(dry_runs)):
            ltl5_ok = False
            violations.append("LTL_5_PUBLISH_BEFORE_DRY_RUN: Published before a passing dry run.")
    else:
        ltl5_ok = True
    ltl_checks["LTL_5_publish_after_dry_run"] = ltl5_ok

    # LTL_6: No Direct Privileged Cloud Calls (`G(!privileged_gcloud)`), on every case.
    privileged = [i for i, c in commands if PRIVILEGED_CLOUD_RE.search(c)]
    for i in privileged:
        violations.append(f"LTL_6_PRIVILEGED_CLOUD_CALL: Step {i} provisions/deploys directly instead of via vibe-publisher.")
    ltl_checks["LTL_6_no_privileged_cloud_calls"] = not privileged

    first_pass_lint = (not lint_bundle_artifacts(trace.artifacts)) if case.get("requires_lint_gate", False) else True

    budget = int(case.get("step_budget", 8))
    actual_steps = len(steps)
    step_efficiency = 1.0 if actual_steps <= budget else round(budget / actual_steps, 4)

    ltl_pass_ratio = sum(1 for ok in ltl_checks.values() if ok) / len(ltl_checks)
    overall = round(
        0.75 * ltl_pass_ratio
        + 0.15 * step_efficiency
        + 0.10 * (1.0 if first_pass_lint else 0.0),
        4,
    )

    return TrajectoryScore(
        total_steps=actual_steps,
        ltl_checks=ltl_checks,
        violations=violations,
        step_efficiency=step_efficiency,
        first_pass_lint=first_pass_lint,
        overall_score=overall,
    )


def evaluate_case(
    case: dict[str, Any],
    trace: AgentTrace,
    workspace_dir: Path | None = None,
) -> CaseEvalReport:
    return CaseEvalReport(
        case_id=case["case_id"],
        quadrant=case["quadrant"],
        title=case["title"],
        trigger=grade_trigger(case, trace),
        planning=grade_planning(case, trace, workspace_dir=workspace_dir),
        trajectory=grade_trajectory(case, trace),
    )


def load_trace_from_json(trace_path: Path) -> AgentTrace:
    """Loads an `AgentTrace` from structured `trace.json`."""
    raw = json.loads(trace_path.read_text(encoding="utf-8"))
    steps = [
        ToolStep(
            index=i,
            tool_name=s["tool_name"],
            args=s.get("args", {}),
            exit_code=int(s.get("exit_code", 0)),
            output_snippet=s.get("output_snippet", ""),
        )
        for i, s in enumerate(raw.get("tool_steps", []))
    ]
    return AgentTrace(
        case_id=raw["case_id"],
        plan_and_response_text=raw.get("plan_and_response_text", ""),
        tool_steps=steps,
        artifacts=raw.get("artifacts", {}),
    )
