#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Positive & negative unit tests for scripts/evaluate_optimiser_pr.py."""

from __future__ import annotations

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
        from optimisers import obean

        self.obean = obean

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
            self.assertFalse(rec["strict_improvement"])
            self.assertFalse(rec["proof_verified"])
            self.assertFalse(rec["eligible_for_algorithm_record"])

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

    def test_identical_incumbent_cannot_enter_archive_while_paired_fields_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cand.sbean"
            # Identical copy of reference incumbent MUST tie (delta=0.0 -> accepted=False!).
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
            self.assertFalse(rec["strict_improvement"])
            self.assertEqual(rec["delta_vs_incumbent"], 0.0)
            self.assertEqual(rec["dimension"], "optimiser_benchmark")
            self.assertFalse(rec["proof_verified"])
            self.assertFalse(rec["eligible_for_algorithm_record"])
            self.assertFalse(rec["autonomous_production_promotion_allowed"])
            self.assertTrue(len(rec["convergence_curve"]) > 0)


if __name__ == "__main__":
    unittest.main()
