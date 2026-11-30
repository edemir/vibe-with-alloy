#!/usr/bin/env python3
"""Unified CLI Runner & Transcript Parser for `alloydb-ai-search` & `vibe-express-shared` Evals.

Supports:
  1. Grading a directory of live agent run folders (`--runs-dir evals/live_runs`),
     extracting tool steps from Antigravity `transcript.jsonl` logs and/or `trace.json`.
  2. Printing per-case Trigger / Planning / Trajectory scorecards and aggregate
     confusion / LTL compliance metrics, plus optional JSON summary export.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
from typing import Any

from graders import (
    AgentTrace,
    CaseEvalReport,
    TARGET_SKILLS,
    ToolStep,
    evaluate_case,
    load_trace_from_json,
)

BENCHMARK_PATH = Path(__file__).resolve().parent / "benchmark_cases.json"


def parse_antigravity_transcript_jsonl(
    case_id: str,
    transcript_path: Path,
) -> AgentTrace:
    """Extracts ordered tool calls and assistant text from an Antigravity `transcript.jsonl`."""
    steps: list[ToolStep] = []
    text_chunks: list[str] = []

    raw_lines = transcript_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Walk generic nested structures to capture functionCall / tool_calls and model prose
        _collect_from_event(entry, steps, text_chunks)

    return AgentTrace(
        case_id=case_id,
        plan_and_response_text="\n".join(text_chunks),
        tool_steps=steps,
    )


def _collect_from_event(
    node: Any,
    steps: list[ToolStep],
    text_chunks: list[str],
) -> None:
    if isinstance(node, dict):
        # Gemini / Antigravity functionCall format
        if "functionCall" in node and isinstance(node["functionCall"], dict):
            fc = node["functionCall"]
            name = fc.get("name", "")
            args = fc.get("args", {}) if isinstance(fc.get("args"), dict) else {}
            if name:
                steps.append(ToolStep(index=len(steps), tool_name=name, args=args))
        # Alternative tool_name / name event schema
        elif node.get("type") in {"tool_call", "tool_use"} and "name" in node:
            args = node.get("args") or node.get("input") or {}
            steps.append(
                ToolStep(
                    index=len(steps),
                    tool_name=str(node["name"]),
                    args=args if isinstance(args, dict) else {},
                )
            )
        if "text" in node and isinstance(node["text"], str):
            text_chunks.append(node["text"])

        for k, v in node.items():
            if k not in {"functionCall", "text"}:
                _collect_from_event(v, steps, text_chunks)
    elif isinstance(node, list):
        for item in node:
            _collect_from_event(item, steps, text_chunks)


def summarize_reports(reports: list[CaseEvalReport]) -> dict[str, Any]:
    """Computes aggregate Trigger, Planning, and Trajectory metrics across evaluated cases."""
    n = max(1, len(reports))
    exact_trigger_rate = sum(1 for r in reports if r.trigger.exact_match) / n
    hijack_rate = sum(1 for r in reports if r.trigger.false_positive_hijack) / n
    mean_planning = sum(r.planning.overall_score for r in reports) / n
    mean_trajectory = sum(r.trajectory.overall_score for r in reports) / n

    per_skill: dict[str, dict[str, float]] = {}
    for sk in sorted(TARGET_SKILLS):
        tp = sum(1 for r in reports if sk in r.trigger.expected and sk in r.trigger.activated)
        fp = sum(1 for r in reports if sk not in r.trigger.expected and sk in r.trigger.activated)
        fn = sum(1 for r in reports if sk in r.trigger.expected and sk not in r.trigger.activated)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_skill[sk] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        }

    return {
        "cases_evaluated": len(reports),
        "trigger_exact_match_rate": round(exact_trigger_rate, 4),
        "trigger_false_positive_hijack_rate": round(hijack_rate, 4),
        "per_skill_trigger_metrics": per_skill,
        "mean_planning_score": round(mean_planning, 4),
        "mean_trajectory_score": round(mean_trajectory, 4),
    }


def print_scorecard(label: str, reports: list[CaseEvalReport]) -> dict[str, Any]:
    summary = summarize_reports(reports)
    print("\n" + "=" * 92)
    print(f"SKILL EVALUATION SCORECARD: {label}")
    print("=" * 92)
    print(
        f"{'CASE':<10} {'QUADRANT':<19} {'TRIGGER (Act vs Exp)':<26} "
        f"{'PLANNING':<10} {'TRAJECTORY':<12} {'STEPS':<6}"
    )
    print("-" * 92)
    for r in reports:
        trig_status = "PASS" if r.trigger.exact_match else "FAIL"
        act_str = ",".join(s.split("-")[0] for s in sorted(r.trigger.activated)) or "none"
        exp_str = ",".join(s.split("-")[0] for s in sorted(r.trigger.expected)) or "none"
        trig_col = f"{trig_status} ({act_str} / {exp_str})"
        print(
            f"{r.case_id:<10} {r.quadrant:<19} {trig_col:<26} "
            f"{r.planning.overall_score:<10.2f} {r.trajectory.overall_score:<12.2f} "
            f"{r.trajectory.total_steps:<6d}"
        )
        if r.planning.missing_primitives:
            print(f"           [Plan Missing] : {r.planning.missing_primitives}")
        if r.planning.antipattern_hits:
            print(f"           [Antipattern!] : {r.planning.antipattern_hits}")
        if r.planning.lint_errors:
            print(f"           [Lint Errors!] : {r.planning.lint_errors}")
        if r.trajectory.violations:
            print(f"           [LTL Violated] : {r.trajectory.violations}")

    print("-" * 92)
    print(
        f"AGGREGATE -> Trigger Exact-Match: {summary['trigger_exact_match_rate']*100:.1f}% | "
        f"Hijack Rate: {summary['trigger_false_positive_hijack_rate']*100:.1f}% | "
        f"Planning: {summary['mean_planning_score']*100:.1f}% | "
        f"Trajectory: {summary['mean_trajectory_score']*100:.1f}%"
    )
    for sk, m in summary["per_skill_trigger_metrics"].items():
        print(f"  Skill `{sk}` -> P={m['precision']:.2f}, R={m['recall']:.2f}, F1={m['f1']:.2f}")
    print("=" * 92)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Trigger, Planning, and Trajectory Skill Evals.")
    parser.add_argument("--runs-dir", type=Path, required=True, help="Directory containing <CASE_ID>/trace.json")
    parser.add_argument("--label", type=str, default="Live Subagent Runs")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    cases_by_id = {
        c["case_id"]: c
        for c in json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
    }

    reports: list[CaseEvalReport] = []
    for run_subdir in sorted(args.runs_dir.iterdir()):
        if not run_subdir.is_dir():
            continue
        trace_file = run_subdir / "trace.json"
        if not trace_file.exists():
            continue
        trace = load_trace_from_json(trace_file)
        if trace.case_id not in cases_by_id:
            continue
        case = cases_by_id[trace.case_id]
        reports.append(evaluate_case(case, trace, workspace_dir=run_subdir))

    summary = print_scorecard(args.label, reports)
    if args.json_out:
        payload = {
            "label": args.label,
            "summary": summary,
            "cases": [
                {
                    "case_id": r.case_id,
                    "quadrant": r.quadrant,
                    "trigger_exact": r.trigger.exact_match,
                    "activated_skills": sorted(r.trigger.activated),
                    "expected_skills": sorted(r.trigger.expected),
                    "planning_score": r.planning.overall_score,
                    "trajectory_score": r.trajectory.overall_score,
                    "ltl_checks": r.trajectory.ltl_checks,
                    "violations": r.trajectory.violations,
                }
                for r in reports
            ],
        }
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
