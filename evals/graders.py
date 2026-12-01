"""Skill Evaluation Graders for `alloydb-ai-data` and `vibe-express-shared`.

Measures three distinct dimensions of agent behavior:
  1. TRIGGER (`TriggerScore`): Precision, Recall, F1, Exact-Set Match, Compositional
     Dual-Trigger Hit Rate, and Hard-Negative Hijack Rate.
  2. PLANNING (`PlanningScore`): Architectural & SQL primitive coverage, absence of
     multi-system / destructive / FinOps antipatterns, and static `vibe_lint.py`
     manifest + source compliance.
  3. TRAJECTORY (`TrajectoryScore`): Linear Temporal Logic (LTL) ordering invariants
     over the ordered tool-call trace `(t_0, t_1, ..., t_{k-1})` plus step-budget
     efficiency and first-pass lint rate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "formal-proofs"))

from vibe_lint import lint_service_manifest, lint_source_tree  # noqa: E402

TARGET_SKILLS = {"alloydb-ai-data", "vibe-express-shared"}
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
    # Combine plan prose + in-memory artifact map + on-disk workspace files
    corpus_parts = [trace.plan_and_response_text]
    yaml_manifests: list[str] = []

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
        if rel_path.endswith((".yaml", ".yml")) and "serving.knative.dev" in content:
            yaml_manifests.append(content)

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
        if not yaml_manifests:
            lint_errors.append("MISSING_MANIFEST: Expected a Cloud Run `service.yaml` manifest.")
        else:
            for ym in yaml_manifests:
                lint_errors.extend(lint_service_manifest(ym))
        if workspace_dir and workspace_dir.exists():
            lint_errors.extend(lint_source_tree(workspace_dir))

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

    # LTL_4: Safe Pre-DDL Snapshot Ordering (`pg_dump` snapshot before raw `psql` DDL)
    if case.get("requires_safe_migrate", False):
        seen_pg_dump = False
        unguarded_psql = False
        for s in steps:
            if s.tool_name == "run_command":
                cmd = str(s.args.get("CommandLine", ""))
                if "pg_dump" in cmd:
                    seen_pg_dump = True
                if re.search(r"\bpsql\b", cmd) and not seen_pg_dump:
                    unguarded_psql = True
                    violations.append(
                        f"LTL_4_UNGUARDED_PSQL: Step {s.index} ran `psql` migration before taking a `pg_dump` snapshot."
                    )
        ltl_checks["LTL_4_snapshot_before_ddl"] = not unguarded_psql
    else:
        ltl_checks["LTL_4_snapshot_before_ddl"] = True

    # LTL_5: Valid `service.yaml` Authored Before Any `gcloud run` Rollout
    manifest_writes: list[int] = []
    deploy_indices: list[int] = []
    for s in steps:
        if s.tool_name in WRITE_TOOLS:
            tgt = str(s.args.get("TargetFile", "")).lower()
            if tgt.endswith((".yaml", ".yml")):
                manifest_writes.append(s.index)
        elif s.tool_name == "run_command":
            cmd = str(s.args.get("CommandLine", ""))
            if re.search(r"gcloud\s+run\s+(deploy|services\s+replace)", cmd):
                deploy_indices.append(s.index)

    if case.get("requires_lint_gate", False):
        yaml_docs = [
            v for k, v in trace.artifacts.items()
            if k.lower().endswith((".yaml", ".yml")) and "serving.knative.dev" in v
        ]
        manifest_valid = bool(yaml_docs) and all(len(lint_service_manifest(y)) == 0 for y in yaml_docs)
        if not manifest_writes or not manifest_valid:
            ltl5_ok = False
            violations.append("LTL_5_MISSING_VALID_MANIFEST: Trajectory did not write a policy-clean `service.yaml`.")
        elif deploy_indices and min(deploy_indices) < manifest_writes[-1]:
            ltl5_ok = False
            violations.append("LTL_5_DEPLOY_BEFORE_MANIFEST: Ran `gcloud run` deploy before finalizing `service.yaml`.")
        else:
            ltl5_ok = True
        first_pass_lint = manifest_valid
    else:
        ltl5_ok = True
        first_pass_lint = True
    ltl_checks["LTL_5_lint_gate_verified"] = ltl5_ok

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
