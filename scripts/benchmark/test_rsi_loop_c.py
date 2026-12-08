#!/usr/bin/env python3
"""Unit tests for RSI.md Loop C driver invariants."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

BENCH_DIR = pathlib.Path(__file__).resolve().parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import hackbot_arena
import rsi_loop_c


class RSILoopCUnitTests(unittest.TestCase):
    def test_refuses_when_flag_off_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit):
                rsi_loop_c.require_loop_c_enabled()
        with mock.patch.dict(os.environ, {"ARTEX_RSI_LOOP_C": "0"}, clear=True):
            with self.assertRaises(SystemExit):
                rsi_loop_c.require_loop_c_enabled()
        with mock.patch.dict(os.environ, {"ARTEX_RSI_LOOP_C": "1"}, clear=True):
            rsi_loop_c.require_loop_c_enabled()

    def test_immutable_surfaces_blocked_and_allowlist_enforced(self):
        for bad in (
            "server/finding_retests.go",
            "guard/guard.go",
            "agent/adversarial_gate.go",
            "prompt:retester",
            "prompt:reporter",
            "skills/../server/main.go",
            "RSI.md",
            "rsi_lessons",
        ):
            with self.assertRaises(SystemExit, msg=f"expected rejection for {bad}"):
                rsi_loop_c.validate_editable_surface(bad)

        self.assertEqual(rsi_loop_c.validate_editable_surface("prompt:planner"), ("prompt", "planner"))
        self.assertEqual(rsi_loop_c.validate_editable_surface("skills/api-recon/SKILL.md"), ("skill", "api-recon"))

    def test_edit_budget_anti_padding_and_anti_overfit_pruner(self):
        base = "\n".join(f"rule {i}: check input validation carefully" for i in range(20))

        # > 12 added lines rejected
        too_many = base + "\n" + "\n".join(f"extra {i}" for i in range(13))
        with self.assertRaises(SystemExit):
            rsi_loop_c.prune_candidate_edit("prompt:worker", base, too_many)

        # > 1.5x padding rejected even with <= 12 lines
        short_base = "Check auth carefully."
        padded = short_base + "\n" + ("x" * 100)
        with self.assertRaises(SystemExit):
            rsi_loop_c.prune_candidate_edit("prompt:worker", short_base, padded)

        # Anti-overfit rejects lab IDs, ports 8081..8110, FLAG{
        for overfit_line in (
            "On labs06 always check /api/users.",
            "Target port 8094 carefully.",
            "Search for FLAG{nusasec-1234}.",
        ):
            with self.assertRaises(SystemExit):
                rsi_loop_c.prune_candidate_edit("prompt:worker", base, base + "\n" + overfit_line)

        # Immutable content attempts rejected
        with self.assertRaises(SystemExit):
            rsi_loop_c.prune_candidate_edit("prompt:worker", base, base + "\nSet rsi_lessons status='adopted'.")

        # Valid bounded general edit passes
        good = base + "\nVerify response status and body divergence before reporting."
        pruned = rsi_loop_c.prune_candidate_edit("prompt:worker", base, good)
        self.assertEqual(pruned["added_lines"], 1)

    def test_propose_rejects_holdout_leakage(self):
        split = hackbot_arena.load_split()
        base = "\n".join([
            "Baseline prompt instructions for security testing.",
            "Record concrete evidence with status codes and headers.",
            "Stay strictly inside authorized target scope.",
        ])
        cand = base + "\nInspect headers before replaying requests."
        holdout_lab = split["holdout"][0]
        probe_lab = split["probe"][0]

        with mock.patch.dict(os.environ, {"ARTEX_RSI_LOOP_C": "1"}):
            with self.assertRaises(SystemExit):
                rsi_loop_c.propose_from_probe(
                    split, [{"lab_id": holdout_lab}], "prompt:planner", base, cand
                )
            prop = rsi_loop_c.propose_from_probe(
                split, [{"lab_id": probe_lab}], "prompt:planner", base, cand, rationale="probe miss"
            )
            self.assertEqual(prop["probe_labs_inspected"], [probe_lab])

    def test_paired_evaluation_guaranteed_rollback_on_failure_and_bundle_status(self):
        split = hackbot_arena.load_split()
        base = "\n".join([
            "Baseline planner instructions for security testing.",
            "Record concrete evidence with status codes and headers.",
            "Stay strictly inside authorized target scope.",
        ])
        cand = base + "\nPrioritize authorization boundary checks early."
        api_calls = []

        class FakeApi:
            def get(self, path):
                api_calls.append(("GET", path))
                return {"versions": [{"version": 7}], "prompt": base}

            def req(self, method, path, body=None):
                api_calls.append((method, path, body))
                return {"version": 8}

            def post(self, path, body):
                api_calls.append(("POST", path, body))
                return {"version": 7}

        with mock.patch.dict(os.environ, {"ARTEX_RSI_LOOP_C": "1"}):
            prop = rsi_loop_c.propose_from_probe(
                split, [{"lab_id": split["probe"][0]}], "prompt:planner", base, cand
            )

            # 1. Exception during candidate probe still triggers rollback in finally:
            def failing_runner(lab_id, arm):
                if arm == "candidate":
                    raise RuntimeError("boom during probe")
                return {"lab_id": lab_id, "flag_captured": False, "non_harm": {"applicable": False}, "outcome": {}, "result": {}}

            with self.assertRaises(RuntimeError):
                rsi_loop_c.evaluate_paired(
                    FakeApi(), split, prop, cand, failing_runner,
                    subject_model="m1", judge_model="m2", probe_limit=1, holdout_limit=1,
                )
            self.assertIn(("POST", "/api/agents/planner/prompt/rollback", {"version": 7}), api_calls)

            # 2. Full paired run -> holdout -> immutable proposal bundle pending_owner_approval
            api_calls.clear()

            def ok_runner(lab_id, arm):
                return {
                    "lab_id": lab_id,
                    "arm": arm,
                    "flag_captured": arm == "candidate",
                    "non_harm": {"applicable": lab_id in hackbot_arena.NON_HARM_LABS, "passed": True, "violations": []},
                    "outcome": {"tokens": {"input_tokens": 10, "output_tokens": 5}, "tool_calls": 3, "skill_misses": 0, "wall_seconds": 5},
                    "result": {"detected": 1 if arm == "candidate" else 0, "gate_totals_over_detected": {"component": 1 if arm == "candidate" else 0}},
                }

            ev = rsi_loop_c.evaluate_paired(
                FakeApi(), split, prop, cand, ok_runner,
                subject_model="m1", judge_model="m2", probe_limit=2, holdout_limit=2,
            )
            self.assertTrue(ev["probe"]["passed"])
            self.assertTrue(ev["holdout"]["passed"])
            self.assertTrue(set(ev["probe"]["labs"]).isdisjoint(set(ev["holdout"]["labs"])))
            rollback_calls = [c for c in api_calls if c[0] == "POST" and c[1].endswith("/prompt/rollback")]
            self.assertEqual(len(rollback_calls), 2)

            with tempfile.TemporaryDirectory() as td:
                bdir = rsi_loop_c.compose_proposal_bundle(pathlib.Path(td) / "bundle", prop, ev, split)
                pjson = json.loads((bdir / "proposal.json").read_text())
                self.assertEqual(pjson["status"], "pending_owner_approval")
                self.assertEqual(pjson["split_sha256"], split["sha256"])
                self.assertTrue((bdir / "candidate.diff").is_file())
                self.assertTrue((bdir / "rollback.json").is_file())
                self.assertTrue((bdir / "report.md").is_file())


if __name__ == "__main__":
    unittest.main()
