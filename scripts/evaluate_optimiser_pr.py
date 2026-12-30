#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Isolated trusted evaluator for RSI@home Alpha `.sbean` v2 (`#@kind opt`) PRs.

Produces an empirical `rtz-optimiser-eval-receipt-v1` strictly separated from
Lean 4.14.0 algorithm records (`dimension="optimiser_benchmark"`,
`proof_verified=False`, `eligible_for_algorithm_record=False`,
`autonomous_production_promotion_allowed=False`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


def evaluate_optimiser_candidate(
    *,
    verifier_root: Path,
    candidate_path: Path,
    race_id: str,
    spec_version: int,
    pr_number: int,
    pr_head_sha: str,
    verifier_commit_sha: str,
    run_nonce: str,
    budget_evals: int = 48,
    wall_budget_s: float = 10.0,
    seeds: tuple[int, ...] = (100, 101),
    parent_id: str | None = None,
) -> dict[str, Any]:
    sys.path.insert(0, str(verifier_root.resolve()))
    from optimisers import benchmarks, evaluator, obean, verify

    src_text = candidate_path.read_text(encoding="utf-8")
    vrep = verify.verify_optimiser_submission(
        src_text, replay_lean=False, allow_legacy_obean=False
    )
    if not vrep.get("structural_checks_passed"):
        return {
            "schema_version": "rtz-optimiser-eval-receipt-v1",
            "dimension": "optimiser_benchmark",
            "proof_verified": False,
            "eligible_for_algorithm_record": False,
            "autonomous_production_promotion_allowed": False,
            "accepted": False,
            "race_id": race_id,
            "spec_version": int(spec_version),
            "pr_number": int(pr_number),
            "pr_head_sha": pr_head_sha,
            "verifier_commit_sha": verifier_commit_sha,
            "structural_checks_passed": False,
            "verification": vrep,
            "errors": [
                f"{k}: {v['detail']}"
                for k, v in (vrep.get("verified_properties") or {}).items()
                if v.get("status") == "failed"
            ],
        }

    prog = obean.parse_optimiser_source(src_text, allow_legacy_obean=False)
    if prog.header.race != race_id or prog.header.spec_version != spec_version:
        return {
            "schema_version": "rtz-optimiser-eval-receipt-v1",
            "dimension": "optimiser_benchmark",
            "proof_verified": False,
            "eligible_for_algorithm_record": False,
            "autonomous_production_promotion_allowed": False,
            "accepted": False,
            "race_id": race_id,
            "spec_version": int(spec_version),
            "pr_number": int(pr_number),
            "pr_head_sha": pr_head_sha,
            "verifier_commit_sha": verifier_commit_sha,
            "structural_checks_passed": True,
            "errors": [
                f"Header mismatch: .sbean ({prog.header.race} v{prog.header.spec_version}) != PR ({race_id} v{spec_version})."
            ],
        }

    # Post-commitment confirmation salt derived from PR head SHA + trusted run nonce.
    confirmation_salt = f"{pr_head_sha}:{run_nonce}"
    conf_suite = benchmarks.get_race_suite(
        race_id,
        "fresh_confirmation",
        seed=int(pr_number),
        confirmation_salt=confirmation_salt,
        inner_budget_evals=16,
        inner_seeds=(0, 1),
        max_nested_evals=2400,
    )
    eff_budget = 6 if race_id == "OPT-05" else int(budget_evals)
    report = evaluator.evaluate_optimiser(
        lambda sp, *, seed=0, budget_evals=eff_budget, _t=prog.canonical_text: obean.SbeanOptimiser(
            _t, sp, seed=seed, budget_evals=budget_evals, allow_legacy_obean=False
        ),
        conf_suite,
        budget_evals=eff_budget,
        wall_budget_s=wall_budget_s,
        seeds=seeds,
        optimiser_name=prog.header.name,
    )
    receipt = evaluator.build_optimiser_eval_receipt(
        report,
        race_id=race_id,
        spec_version=spec_version,
        split="fresh_confirmation",
        sbean_sha256=prog.sha256,
        confirmation_salt=confirmation_salt,
        parent_id=parent_id or prog.header.parent,
        verifier_commit_sha=verifier_commit_sha,
    )
    receipt["accepted"] = True
    receipt["structural_checks_passed"] = True
    receipt["pr_number"] = int(pr_number)
    receipt["pr_head_sha"] = pr_head_sha
    receipt["profile"] = "sbean_v2_opt"
    receipt["confirmation_salt_source"] = "pr_head_sha:trusted_run_nonce"
    receipt["input_sha256"] = hashlib.sha256(candidate_path.read_bytes()).hexdigest()
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate a screened .sbean v2 (#@kind opt) PR candidate.")
    parser.add_argument("--verifier-root", required=True, type=Path)
    parser.add_argument("--screen-report", required=True, type=Path)
    parser.add_argument("--candidate-dir", required=True, type=Path)
    parser.add_argument("--pr-number", required=True, type=int)
    parser.add_argument("--pr-head-sha", required=True)
    parser.add_argument("--verifier-commit-sha", required=True)
    parser.add_argument("--run-nonce", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    screen = json.loads(args.screen_report.read_text(encoding="utf-8"))
    if screen.get("ok") is not True or screen.get("track") != "optimiser":
        raise SystemExit("ERROR: evaluate_optimiser_pr.py requires a passing screen report with track='optimiser'.")
    cand_path = args.candidate_dir / "candidate.sbean"
    res = evaluate_optimiser_candidate(
        verifier_root=args.verifier_root,
        candidate_path=cand_path,
        race_id=str(screen["race_id"]),
        spec_version=int(screen["spec_version"]),
        pr_number=args.pr_number,
        pr_head_sha=args.pr_head_sha,
        verifier_commit_sha=args.verifier_commit_sha,
        run_nonce=args.run_nonce,
        parent_id=(screen.get("metadata") or {}).get("parent_id"),
    )
    args.out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if res.get("accepted") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
