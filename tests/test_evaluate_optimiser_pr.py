#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Positive & negative unit tests for scripts/evaluate_optimiser_pr.py (Alpha-r3)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
ENGINE_ROOT = REPO_ROOT.parent / "race-to-zero-engine"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evaluate_optimiser_pr as eop  # noqa: E402


class TestEvaluateOptimiserPr(unittest.TestCase):
    def setUp(self) -> None:
        if not ENGINE_ROOT.is_dir():
            self.skipTest("Sibling race-to-zero-engine checkout unavailable")
        if str(ENGINE_ROOT) not in sys.path:
            sys.path.insert(0, str(ENGINE_ROOT))
        from optimisers import acceptance, obean

        self.obean = obean
        self.acceptance = acceptance

    def test_header_mismatch_and_invalid_sbean_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cand.sbean"
            # Valid OPT-01 file submitted to OPT-02 PR MUST reject.
            p.write_text(self.obean.BUILTIN_SBEAN_OPT_PROGRAMS["opt_metropolis_v1"], encoding="utf-8")
            rec = eop.evaluate_optimiser_candidate(
                verifier_root=ENGINE_ROOT,
                candidate_path=p,
                race_id="OPT-02",
                spec_version=1,
                pr_number=101,
                pr_head_sha="a" * 40,
                verifier_commit_sha="b" * 40,
                run_nonce="n1",
                budget_evals=16,
                seeds=(10,),
            )
            self.assertFalse(rec["accepted"])
            self.assertFalse(rec["advances_incumbent"])
            self.assertEqual(rec["classification"], "rejected_invalid")
            self.assertFalse(rec["proof_verified"])
            self.assertFalse(rec["eligible_for_algorithm_record"])
            self.assertEqual(rec["receipt_sha256"], self.acceptance.compute_receipt_sha256(rec))

            # Legacy .obean MUST be rejected.
            p.write_text("#@obean version=1\n#@kind obean\n{}\n", encoding="utf-8")
            rec_old = eop.evaluate_optimiser_candidate(
                verifier_root=ENGINE_ROOT,
                candidate_path=p,
                race_id="OPT-01",
                spec_version=1,
                pr_number=102,
                pr_head_sha="a" * 40,
                verifier_commit_sha="b" * 40,
                run_nonce="n2",
                budget_evals=16,
                seeds=(10,),
            )
            self.assertFalse(rec_old["accepted"])
            self.assertFalse(rec_old["structural_checks_passed"])
            self.assertEqual(rec_old["classification"], "rejected_invalid")

    def test_identical_incumbent_rejected_and_bound_fields_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cand.sbean"
            # Identical copy of bootstrap incumbent MUST tie -> rejected_non_improving.
            p.write_text(self.obean.BUILTIN_SBEAN_OPT_PROGRAMS["opt_metropolis_v1"], encoding="utf-8")
            rec = eop.evaluate_optimiser_candidate(
                verifier_root=ENGINE_ROOT,
                candidate_path=p,
                race_id="OPT-01",
                spec_version=1,
                pr_number=103,
                pr_head_sha="c" * 40,
                verifier_commit_sha="d" * 40,
                run_nonce="n3",
                budget_evals=16,
                seeds=(100, 101),
            )
            self.assertTrue(rec["structural_checks_passed"])
            self.assertFalse(rec["accepted"])
            self.assertFalse(rec["advances_incumbent"])
            self.assertEqual(rec["classification"], "rejected_non_improving")
            self.assertEqual(rec["delta_vs_incumbent"], 0.0)
            self.assertEqual(rec["incumbent_id"], "opt_metropolis_v1")
            self.assertEqual(rec["incumbent_generation"], 0)
            self.assertEqual(rec["generation"], 1)
            self.assertEqual(rec["contract_revision"], "alpha-r3")
            self.assertIn("uniform_random", rec["conventional_controls"])
            self.assertIn("paired_statistics", rec)
            self.assertEqual(rec["receipt_sha256"], self.acceptance.compute_receipt_sha256(rec))
            self.assertFalse(rec["proof_verified"])
            self.assertFalse(rec["eligible_for_algorithm_record"])
            self.assertFalse(rec["autonomous_production_promotion_allowed"])
            self.assertTrue(len(rec["convergence_curve"]) > 0)

    def test_dynamic_incumbent_resolved_from_ledger_and_duplicate_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            g1_src = self.obean.BUILTIN_SBEAN_OPT_PROGRAMS["opt_es_momentum_v1"].replace(
                "opt_es_momentum_v1", "opt01_gen1_test"
            ).replace("#@parent none", "#@parent opt_metropolis_v1")
            g1_prog = self.obean.parse_optimiser_source(g1_src, allow_legacy_obean=False)
            g1_dir = root / "submissions" / "OPT-01" / "v1" / "gen1-test"
            g1_dir.mkdir(parents=True)
            g1_path = g1_dir / "candidate.sbean"
            g1_path.write_text(g1_src, encoding="utf-8")

            ledger_path = root / "ledger.jsonl"
            ledger_path.write_text(
                "\n".join([
                    json.dumps({
                        "event_id": "opt-reg-1",
                        "type": "optimiser_registered",
                        "optimiser_id": "opt-01-gen1-test",
                        "parent_id": "opt_metropolis_v1",
                        "generation": 1,
                        "sbean_sha256": g1_prog.sha256,
                    }),
                    json.dumps({
                        "event_id": "opt-eval-1",
                        "type": "optimiser_evaluated",
                        "optimiser_id": "opt-01-gen1-test",
                        "race_id": "OPT-01",
                        "spec_version": 1,
                        "generation": 1,
                        "classification": "confirmed_improvement",
                        "advances_incumbent": True,
                        "sbean_sha256": g1_prog.sha256,
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            # Duplicate of confirmed Gen 1 -> dynamically compares vs opt-01-gen1-test & rejects duplicate.
            rec = eop.evaluate_optimiser_candidate(
                verifier_root=ENGINE_ROOT,
                candidate_path=g1_path,
                race_id="OPT-01",
                spec_version=1,
                pr_number=104,
                pr_head_sha="e" * 40,
                verifier_commit_sha="f" * 40,
                run_nonce="n4",
                ledger_path=ledger_path,
                submissions_root=root,
                submission_id="dup-cand",
                budget_evals=12,
                seeds=(100,),
                parent_id="opt-01-gen1-test",
            )
            self.assertEqual(rec["incumbent_id"], "opt-01-gen1-test")
            self.assertEqual(rec["incumbent_generation"], 1)
            self.assertEqual(rec["generation"], 2)
            self.assertTrue(rec["is_duplicate"])
            self.assertEqual(rec["classification"], "rejected_non_improving")
            self.assertFalse(rec["accepted"])


if __name__ == "__main__":
    unittest.main()
