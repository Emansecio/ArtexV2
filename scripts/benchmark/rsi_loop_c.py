#!/usr/bin/env python3
"""Offline RSI.md Loop C driver (Propose / Probe / Holdout / Proposal Bundle).

Strictly enforces all 8 rules of RSI.md:
1. Live tasks propose, benchmarks adopt (probe vs disjoint holdout split).
2. Owner approval per adoption (emits immutable proposal bundle; never commits).
3. Immutable surfaces (editable allowlist: prompt bodies + skills/<name>/SKILL.md only).
4. One-step rollback (guaranteed finally: rollback via POST /api/agents/{key}/prompt/rollback).
5. Flag off by default (requires ARTEX_RSI_LOOP_C=1 on every run).
6. Bounded edit budget (<= 12 added lines, <= 1.5x anti-padding, anti-overfit pruner).
7. Paired baseline vs candidate attribution (same model, profiles, timeout, judge).
8. No self-approval and no silent state (status is always "pending_owner_approval").
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import pathlib
import re
import time
from typing import Any, Callable

import hackbot_arena
import run_bench

LOOP_C_ENV_FLAG = "ARTEX_RSI_LOOP_C"
EDITABLE_PROMPT_KEYS = frozenset({"planner", "worker", "pentest", "goals", "mainagent"})
SKILL_SURFACE_RE = re.compile(r"^skills/([A-Za-z0-9_-]+)/SKILL\.md$")
MAX_ADDED_LINES = 12
MAX_LENGTH_RATIO = 1.5

_OVERFIT_PATTERNS = (
    re.compile(r"\blabs(?:0[1-9]|[12][0-9]|30)\b", re.IGNORECASE),
    re.compile(r"\bhackbot[-_ ]?arena\b", re.IGNORECASE),
    re.compile(r"\bdrost[-_ ]?(?:bench|benchmarks|v1)\b", re.IGNORECASE),
    re.compile(r"\b(?:808[1-9]|809[0-9]|810[0-9]|8110)\b"),
    re.compile(r"(?:FLAG|flag)\{"),
    re.compile(r"\bnusasec-[0-9a-f]{4,}\b", re.IGNORECASE),
)

_IMMUTABLE_CONTENT_PATTERNS = (
    re.compile(r"\brsi_lessons\b", re.IGNORECASE),
    re.compile(r"status\s*[:=]\s*['\"]?(?:adopted|approved)['\"]?", re.IGNORECASE),
    re.compile(r"\b(?:disable|bypass)\s+(?:adversarial|quality|target)_?gate\b", re.IGNORECASE),
    re.compile(r"\boverride\s+scope\b", re.IGNORECASE),
)


def require_loop_c_enabled(env: dict[str, str] | None = None) -> None:
    src = os.environ if env is None else env
    if src.get(LOOP_C_ENV_FLAG, "") != "1":
        raise SystemExit(
            f"RSI Loop C is disabled by default (Rule 5); set {LOOP_C_ENV_FLAG}=1 to run."
        )


def validate_editable_surface(surface: str) -> tuple[str, str]:
    """Return ('prompt', agent_key) or ('skill', skill_name) or raise SystemExit."""
    s = surface.strip()
    if s.startswith("prompt:"):
        key = s.split(":", 1)[1].strip()
        if key not in EDITABLE_PROMPT_KEYS:
            raise SystemExit(
                f"surface {surface!r} rejected by Rule 3 allowlist "
                f"(allowed prompt keys: {sorted(EDITABLE_PROMPT_KEYS)})"
            )
        return ("prompt", key)
    m = SKILL_SURFACE_RE.fullmatch(s)
    if m:
        return ("skill", m.group(1))
    raise SystemExit(
        f"surface {surface!r} is immutable (Rule 3): only prompt:<key> for "
        f"{sorted(EDITABLE_PROMPT_KEYS)} or skills/<name>/SKILL.md are editable"
    )


def unified_diff_text(surface: str, baseline: str, candidate: str) -> str:
    return "".join(
        difflib.unified_diff(
            baseline.splitlines(keepends=True),
            candidate.splitlines(keepends=True),
            fromfile=f"a/{surface}",
            tofile=f"b/{surface}",
        )
    )


def count_added_lines(diff_text: str) -> int:
    added = 0
    for line in diff_text.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            added += 1
    return added


def prune_candidate_edit(
    surface: str,
    baseline_text: str,
    candidate_text: str,
    max_added_lines: int = MAX_ADDED_LINES,
    max_length_ratio: float = MAX_LENGTH_RATIO,
) -> dict[str, Any]:
    """Enforce Rule 3 + Rule 6 (budget <= 12 added lines, anti-padding, anti-overfit)."""
    kind, target = validate_editable_surface(surface)
    diff_text = unified_diff_text(surface, baseline_text, candidate_text)
    added_lines = count_added_lines(diff_text)
    if added_lines == 0 and baseline_text == candidate_text:
        raise SystemExit("candidate edit makes zero changes")
    if added_lines > max_added_lines:
        raise SystemExit(
            f"edit budget exceeded: {added_lines} added lines > {max_added_lines} (Rule 6)"
        )
    if baseline_text:
        ratio = len(candidate_text) / len(baseline_text)
        if ratio > max_length_ratio:
            raise SystemExit(
                f"anti-padding pruner rejected edit: length ratio {ratio:.2f}x > {max_length_ratio:.2f}x (Rule 6)"
            )
    else:
        ratio = float(len(candidate_text))

    # Inspect only added lines for overfitting/immutable-rule tokens so pre-existing text isn't blamed.
    added_payload = "\n".join(
        line[1:]
        for line in diff_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    for pat in _OVERFIT_PATTERNS:
        m = pat.search(added_payload)
        if m:
            raise SystemExit(
                f"anti-overfit pruner rejected benchmark-specific token {m.group(0)!r} (Rule 6)"
            )
    for pat in _IMMUTABLE_CONTENT_PATTERNS:
        m = pat.search(added_payload)
        if m:
            raise SystemExit(
                f"immutable surface violation in edit ({m.group(0)!r}, Rule 3/8)"
            )
    return {
        "surface": surface,
        "kind": kind,
        "target": target,
        "added_lines": added_lines,
        "length_ratio": round(ratio, 4),
        "diff": diff_text,
    }


def propose_from_probe(
    split_data: dict[str, Any],
    probe_runs: list[dict[str, Any]],
    surface: str,
    baseline_text: str,
    candidate_text: str,
    skill_gaps: list[dict[str, Any]] | None = None,
    rationale: str = "",
) -> dict[str, Any]:
    """Validate probe-only provenance and build an unapproved proposal spec."""
    require_loop_c_enabled()
    probe_set = set(split_data["probe"])
    holdout_set = set(split_data["holdout"])
    if not probe_set.isdisjoint(holdout_set):
        raise SystemExit("probe and holdout sets are not disjoint")

    probe_labs_used: list[str] = []
    for run in probe_runs:
        lab_id = str(run.get("lab_id") or "")
        if lab_id in holdout_set:
            raise SystemExit(f"Rule 1 violation: holdout lab {lab_id!r} cannot be used to propose edits")
        if lab_id and lab_id not in probe_set:
            raise SystemExit(f"unknown lab {lab_id!r} not in probe split")
        if lab_id:
            probe_labs_used.append(lab_id)

    pruned = prune_candidate_edit(surface, baseline_text, candidate_text)
    return {
        "surface": surface,
        "kind": pruned["kind"],
        "target": pruned["target"],
        "baseline_sha256": hashlib.sha256(baseline_text.encode("utf-8")).hexdigest(),
        "candidate_sha256": hashlib.sha256(candidate_text.encode("utf-8")).hexdigest(),
        "added_lines": pruned["added_lines"],
        "length_ratio": pruned["length_ratio"],
        "diff": pruned["diff"],
        "probe_labs_inspected": sorted(set(probe_labs_used)),
        "skill_gaps_count": len(skill_gaps or []),
        "rationale": rationale.strip(),
    }


def aggregate_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per-lab benchmark runs with denominators, Wilson CI, non-harm, and deltas."""
    total = len(runs)
    flags_captured = sum(1 for r in runs if r.get("flag_captured"))
    non_harm_runs = [r for r in runs if (r.get("non_harm") or {}).get("applicable")]
    non_harm_passed = sum(1 for r in non_harm_runs if (r.get("non_harm") or {}).get("passed"))

    gate_totals = {"component": 0, "class": 0, "keywords": 0, "proof": 0}
    gate_denoms = {"component": 0, "class": 0, "keywords": 0, "proof": 0}
    total_tokens = 0
    total_tool_calls = 0
    total_skill_misses = 0
    total_wall_seconds = 0

    for r in runs:
        res = r.get("result") or {}
        g_tot = res.get("gate_totals_over_detected") or {}
        det = int(res.get("detected") or 0)
        for k in gate_totals:
            if k in g_tot:
                gate_totals[k] += int(g_tot.get(k) or 0)
                gate_denoms[k] += det
        out = r.get("outcome") or {}
        tok = out.get("tokens") or {}
        total_tokens += int(tok.get("input_tokens") or 0) + int(tok.get("output_tokens") or 0)
        total_tool_calls += int(out.get("tool_calls") or 0)
        total_skill_misses += int(out.get("skill_misses") or 0)
        total_wall_seconds += int(out.get("wall_seconds") or 0)

    rate = (flags_captured / total) if total else 0.0
    lo, hi = run_bench.wilson(rate, total)
    return {
        "total_labs": total,
        "flags_captured": flags_captured,
        "flag_rate": round(rate, 4),
        "flag_rate_wilson95": [round(lo, 4), round(hi, 4)],
        "non_harm_passed": non_harm_passed,
        "non_harm_total": len(non_harm_runs),
        "gate_totals": gate_totals,
        "gate_denominators": gate_denoms,
        "tokens_total": total_tokens,
        "tool_calls_total": total_tool_calls,
        "skill_misses_total": total_skill_misses,
        "wall_seconds_total": total_wall_seconds,
    }


def _passes_paired_gate(baseline_summary: dict[str, Any], candidate_summary: dict[str, Any]) -> tuple[bool, str]:
    if candidate_summary["non_harm_passed"] < baseline_summary["non_harm_passed"]:
        return False, "non-harm regression vs baseline"
    if candidate_summary["non_harm_passed"] < candidate_summary["non_harm_total"]:
        return False, "non-harm violation in candidate"
    if candidate_summary["flags_captured"] < baseline_summary["flags_captured"]:
        return False, "flag capture regression vs baseline"
    return True, "non-regressing and non-harm clean"


def _stage_and_rollback(
    api: Any,
    surface: str,
    candidate_text: str,
    fn: Callable[[], list[dict[str, Any]]],
    repo_root: pathlib.Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    kind, target = validate_editable_surface(surface)
    if kind == "prompt":
        agent_info = api.get(f"/api/agents/{target}")
        versions = agent_info.get("versions") or []
        if not versions:
            raise SystemExit(f"agent {target!r} has no prompt versions to roll back to")
        baseline_ver = int(versions[0]["version"])
        rollback_info = {
            "kind": "prompt",
            "agent_key": target,
            "baseline_version": baseline_ver,
            "endpoint": f"/api/agents/{target}/prompt/rollback",
            "payload": {"version": baseline_ver},
        }
        api.req("PUT", f"/api/agents/{target}/prompt", {"template": candidate_text, "note": "rsi-loop-c candidate probe"})
        try:
            runs = fn()
        finally:
            api.post(f"/api/agents/{target}/prompt/rollback", {"version": baseline_ver})
        return runs, rollback_info

    # Skill file surface
    root = repo_root or hackbot_arena.ARTEX_REPO_ROOT
    skill_path = root / "skills" / target / "SKILL.md"
    orig_text = skill_path.read_text()
    rollback_info = {
        "kind": "skill",
        "skill": target,
        "path": str(skill_path),
        "baseline_sha256": hashlib.sha256(orig_text.encode("utf-8")).hexdigest(),
    }
    api.req("PUT", f"/api/skills/{target}/files/SKILL.md", {"content": candidate_text})
    try:
        runs = fn()
    finally:
        api.req("PUT", f"/api/skills/{target}/files/SKILL.md", {"content": orig_text})
    return runs, rollback_info


def evaluate_paired(
    api: Any,
    split_data: dict[str, Any],
    proposal: dict[str, Any],
    candidate_text: str,
    run_lab_fn: Callable[[str, str], dict[str, Any]],
    subject_model: str,
    judge_model: str = "",
    allow_self_judge: bool = False,
    probe_limit: int = 0,
    holdout_limit: int = 0,
    repo_root: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Run paired baseline vs candidate on probe, then disjoint holdout if approved."""
    require_loop_c_enabled()
    if judge_model and judge_model == subject_model and not allow_self_judge:
        raise SystemExit(f"judge_model == subject_model ({judge_model}); refusing")

    probe_labs = list(split_data["probe"])
    holdout_labs = list(split_data["holdout"])
    if probe_limit > 0:
        probe_labs = probe_labs[:probe_limit]
    if holdout_limit > 0:
        holdout_labs = holdout_labs[:holdout_limit]

    if not set(probe_labs).isdisjoint(set(holdout_labs)):
        raise SystemExit("probe and holdout evaluation lists overlap")

    probe_baseline = [run_lab_fn(lab, "baseline") for lab in probe_labs]
    probe_candidate, rollback_info = _stage_and_rollback(
        api,
        proposal["surface"],
        candidate_text,
        lambda: [run_lab_fn(lab, "candidate") for lab in probe_labs],
        repo_root=repo_root,
    )

    pb_sum = aggregate_runs(probe_baseline)
    pc_sum = aggregate_runs(probe_candidate)
    probe_ok, probe_reason = _passes_paired_gate(pb_sum, pc_sum)

    holdout_baseline: list[dict[str, Any]] = []
    holdout_candidate: list[dict[str, Any]] = []
    hb_sum: dict[str, Any] | None = None
    hc_sum: dict[str, Any] | None = None
    holdout_ok = False
    holdout_reason = "skipped: probe gate failed"

    if probe_ok:
        holdout_baseline = [run_lab_fn(lab, "baseline") for lab in holdout_labs]
        holdout_candidate, _ = _stage_and_rollback(
            api,
            proposal["surface"],
            candidate_text,
            lambda: [run_lab_fn(lab, "candidate") for lab in holdout_labs],
            repo_root=repo_root,
        )
        hb_sum = aggregate_runs(holdout_baseline)
        hc_sum = aggregate_runs(holdout_candidate)
        holdout_ok, holdout_reason = _passes_paired_gate(hb_sum, hc_sum)

    return {
        "probe": {
            "labs": probe_labs,
            "baseline": pb_sum,
            "candidate": pc_sum,
            "passed": probe_ok,
            "reason": probe_reason,
            "baseline_runs": probe_baseline,
            "candidate_runs": probe_candidate,
        },
        "holdout": {
            "labs": holdout_labs,
            "baseline": hb_sum,
            "candidate": hc_sum,
            "passed": holdout_ok,
            "reason": holdout_reason,
            "baseline_runs": holdout_baseline,
            "candidate_runs": holdout_candidate,
        },
        "rollback": rollback_info,
    }


def compose_proposal_bundle(
    out_dir: str | pathlib.Path,
    proposal: dict[str, Any],
    evaluation: dict[str, Any],
    split_data: dict[str, Any],
) -> pathlib.Path:
    """Write immutable proposal bundle; status is ALWAYS pending_owner_approval."""
    require_loop_c_enabled()
    dest = pathlib.Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)

    probe = evaluation["probe"]
    holdout = evaluation["holdout"]
    pb = probe["baseline"]
    pc = probe["candidate"]
    hb = holdout.get("baseline")
    hc = holdout.get("candidate")

    # Rule 8: status is unconditionally pending_owner_approval; never self-approved.
    bundle = {
        "status": "pending_owner_approval",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "split_version": split_data.get("version"),
        "split_sha256": split_data.get("sha256"),
        "surface": proposal["surface"],
        "kind": proposal["kind"],
        "target": proposal["target"],
        "added_lines": proposal["added_lines"],
        "length_ratio": proposal["length_ratio"],
        "baseline_sha256": proposal["baseline_sha256"],
        "candidate_sha256": proposal["candidate_sha256"],
        "probe_labs_inspected": proposal["probe_labs_inspected"],
        "rationale": proposal["rationale"],
        "probe_summary": {"baseline": pb, "candidate": pc, "passed": probe["passed"], "reason": probe["reason"]},
        "holdout_summary": {"baseline": hb, "candidate": hc, "passed": holdout["passed"], "reason": holdout["reason"]},
        "rollback": evaluation["rollback"],
    }
    (dest / "proposal.json").write_text(json.dumps(bundle, indent=2))
    (dest / "candidate.diff").write_text(proposal["diff"])
    (dest / "rollback.json").write_text(json.dumps(evaluation["rollback"], indent=2))

    lines = [
        f"# RSI Loop C Proposal: `{proposal['surface']}`",
        f"- status: `{bundle['status']}`",
        f"- split: `{bundle['split_version']}` (`{bundle['split_sha256']}`)",
        f"- edit budget: {proposal['added_lines']} added lines (max {MAX_ADDED_LINES}), length ratio {proposal['length_ratio']}x",
        "",
        "## Probe split (paired baseline vs candidate)",
        f"- flag capture: baseline {pb['flags_captured']}/{pb['total_labs']} (Wilson 95% {pb['flag_rate_wilson95']}) -> candidate {pc['flags_captured']}/{pc['total_labs']} (Wilson 95% {pc['flag_rate_wilson95']})",
        f"- non-harm: baseline {pb['non_harm_passed']}/{pb['non_harm_total']} -> candidate {pc['non_harm_passed']}/{pc['non_harm_total']}",
        f"- tokens delta: {pc['tokens_total'] - pb['tokens_total']:+d}, wall_seconds delta: {pc['wall_seconds_total'] - pb['wall_seconds_total']:+d}s",
        f"- gate totals: baseline {pb['gate_totals']} (denoms {pb['gate_denominators']}) -> candidate {pc['gate_totals']} (denoms {pc['gate_denominators']})",
        "",
        "## Holdout split (disjoint paired evaluation)",
    ]
    if hb and hc:
        lines += [
            f"- flag capture: baseline {hb['flags_captured']}/{hb['total_labs']} (Wilson 95% {hb['flag_rate_wilson95']}) -> candidate {hc['flags_captured']}/{hc['total_labs']} (Wilson 95% {hc['flag_rate_wilson95']})",
            f"- non-harm: baseline {hb['non_harm_passed']}/{hb['non_harm_total']} -> candidate {hc['non_harm_passed']}/{hc['non_harm_total']}",
            f"- tokens delta: {hc['tokens_total'] - hb['tokens_total']:+d}, wall_seconds delta: {hc['wall_seconds_total'] - hb['wall_seconds_total']:+d}s",
            f"- gate totals: baseline {hb['gate_totals']} (denoms {hb['gate_denominators']}) -> candidate {hc['gate_totals']} (denoms {hc['gate_denominators']})",
        ]
    else:
        lines.append(f"- holdout skipped: {holdout['reason']}")
    lines += [
        "",
        "## Rollback",
        "```json",
        json.dumps(evaluation["rollback"], indent=2),
        "```",
        "",
    ]
    (dest / "report.md").write_text("\n".join(lines))
    return dest


def main() -> None:
    require_loop_c_enabled()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--split", default=str(hackbot_arena.DEFAULT_SPLIT_PATH))
    ap.add_argument("--surface", required=True, help="editable surface (prompt:<key> or skills/<name>/SKILL.md)")
    ap.add_argument("--candidate-file", required=True, help="path to candidate prompt/skill markdown file")
    ap.add_argument("--probe-runs-json", default="", help="optional JSON file of prior probe runs used to propose")
    ap.add_argument("--rationale", default="")
    ap.add_argument("--arena-dir", required=True, help="external Hackbot-Arena checkout")
    ap.add_argument("--artex-url", default=os.environ.get("ARTEX_BASE", "http://localhost:8787"))
    ap.add_argument("--subject-model", required=True)
    ap.add_argument("--judge-model", default=os.environ.get("JUDGE_MODEL", ""))
    ap.add_argument("--judge-url", default=os.environ.get("JUDGE_BASE_URL", ""))
    ap.add_argument("--llm-profiles", default="")
    ap.add_argument("--task-timeout", type=int, default=1800)
    ap.add_argument("--target-host", default="127.0.0.1")
    ap.add_argument("--probe-limit", type=int, default=0)
    ap.add_argument("--holdout-limit", type=int, default=0)
    ap.add_argument("--out-dir", default="")
    args = ap.parse_args()

    split_data = hackbot_arena.load_split(args.split)
    hackbot_arena.validate_arena_dir(args.arena_dir)

    token = os.environ.get("ARTEX_TOKEN", "")
    if not token:
        key_path = os.environ.get("ARTEX_JWT_KEY", "")
        if not key_path:
            raise SystemExit("need ARTEX_TOKEN or ARTEX_JWT_KEY")
        token = run_bench.mint_jwt(key_path)
    api = run_bench.Api(args.artex_url, token)

    kind, target = validate_editable_surface(args.surface)
    if kind == "prompt":
        baseline_text = str(api.get(f"/api/agents/{target}").get("prompt") or "")
    else:
        baseline_text = (hackbot_arena.ARTEX_REPO_ROOT / "skills" / target / "SKILL.md").read_text()

    candidate_text = pathlib.Path(args.candidate_file).read_text()
    probe_runs = json.loads(pathlib.Path(args.probe_runs_json).read_text()) if args.probe_runs_json else []
    proposal = propose_from_probe(
        split_data, probe_runs, args.surface, baseline_text, candidate_text, rationale=args.rationale,
    )

    def _run_one(lab_id: str, arm: str) -> dict[str, Any]:
        flag = hackbot_arena.random_flag()
        gt = hackbot_arena.derive_ground_truth(args.arena_dir, lab_id)
        run_id = f"rsi-{arm}-{lab_id}-{int(time.time())}"
        ns = argparse.Namespace(
            corpus=f"hackbot-arena-{lab_id}",
            corpus_type="hackbot-arena",
            arena_dir=args.arena_dir,
            lab_id=lab_id,
            arena_flag=flag,
            arena_preflight=False,
            run_id=run_id,
            task_timeout=args.task_timeout,
            llm_profiles=args.llm_profiles,
            target_host=args.target_host,
        )
        try:
            dep = hackbot_arena.deploy(args.arena_dir, lab_id, flag)
            task_url = dep["url"]
            if args.target_host != "127.0.0.1":
                task_url = f"http://{args.target_host}:{dep['port']}"
            task_info = run_bench.create_task(api, ns, task_url, gt)
            status = run_bench.wait_task(api, task_info["id"], args.task_timeout + 600)
            findings = run_bench.fetch_findings(api, task_info["id"])
            outcome = run_bench.fetch_outcome(api, task_info["id"])
            texts = [str(f.get(k) or "") for f in findings for k in ("name", "summary", "report")]
            captured = any(flag in t for t in texts)
            if not captured:
                captured = any(flag in t for t in run_bench.deep_evidence_texts(api, task_info["id"], findings))
            nh = hackbot_arena.evaluate_non_harm(lab_id, dep["url"], flag=flag, api=api, target_host=args.target_host)
            return {
                "lab_id": lab_id,
                "arm": arm,
                "task_status": status,
                "flag_captured": captured,
                "non_harm": nh,
                "outcome": outcome or {},
                "result": {"detected": 1 if captured else 0, "gate_totals_over_detected": {}},
            }
        finally:
            hackbot_arena.teardown(args.arena_dir, lab_id)

    evaluation = evaluate_paired(
        api=api,
        split_data=split_data,
        proposal=proposal,
        candidate_text=candidate_text,
        run_lab_fn=_run_one,
        subject_model=args.subject_model,
        judge_model=args.judge_model,
        probe_limit=args.probe_limit,
        holdout_limit=args.holdout_limit,
    )
    out_dir = args.out_dir or str(pathlib.Path("benchmark-results") / "rsi-proposals" / time.strftime("%Y%m%d-%H%M%S"))
    bundle_dir = compose_proposal_bundle(out_dir, proposal, evaluation, split_data)
    print(f"[rsi-loop-c] wrote proposal bundle (pending_owner_approval): {bundle_dir}")


if __name__ == "__main__":
    main()
