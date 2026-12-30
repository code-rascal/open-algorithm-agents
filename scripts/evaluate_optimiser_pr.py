#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Isolated trusted evaluator & hybrid-PQ receipt signer for RSI@home Alpha `.sbean` v2 (`#@kind opt`) PRs.

Produces an empirical `rtz-optimiser-eval-receipt-v1` strictly separated from
Lean 4.14.0 algorithm records (`dimension="optimiser_benchmark"`,
`proof_verified=False`, `eligible_for_algorithm_record=False`,
`autonomous_production_promotion_allowed=False`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any


def _incumbent_program_name(race_id: str) -> str:
    # Frozen Gen 0 reference seed used as the baseline incumbent for each Alpha race.
    return "opt_metropolis_v1"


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
    budget_evals: int = 80,
    wall_budget_s: float = 15.0,
    seeds: tuple[int, ...] = (100, 101, 102),
    parent_id: str | None = None,
    generation: int = 1,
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
            "strict_improvement": False,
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
            "strict_improvement": False,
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
    eff_budget = 8 if race_id == "OPT-05" else int(budget_evals)
    eff_seeds = seeds[:2] if race_id == "OPT-05" else seeds
    kw: dict[str, Any] = {}
    if race_id == "OPT-05":
        kw = {"inner_budget_evals": 16, "inner_seeds": (0, 1), "max_nested_evals": 4800}

    # ONE stateless confirmation suite evaluated identically for BOTH candidate & incumbent.
    conf_suite = benchmarks.get_race_suite(
        race_id,
        "fresh_confirmation",
        seed=int(pr_number),
        confirmation_salt=confirmation_salt,
        **kw,
    )
    inc_name = _incumbent_program_name(race_id)
    inc_src = obean.BUILTIN_SBEAN_OPT_PROGRAMS[inc_name]

    cand_report = evaluator.evaluate_optimiser(
        lambda sp, *, seed=0, b=eff_budget, _t=prog.canonical_text: obean.SbeanOptimiser(
            _t, sp, seed=seed, budget_evals=b, allow_legacy_obean=False
        ),
        conf_suite,
        budget_evals=eff_budget,
        wall_budget_s=wall_budget_s,
        seeds=eff_seeds,
        optimiser_name=prog.header.name,
    )
    inc_report = evaluator.evaluate_optimiser(
        lambda sp, *, seed=0, b=eff_budget, _t=inc_src: obean.SbeanOptimiser(
            _t, sp, seed=seed, budget_evals=b, allow_legacy_obean=False
        ),
        conf_suite,
        budget_evals=eff_budget,
        wall_budget_s=wall_budget_s,
        seeds=eff_seeds,
        optimiser_name=inc_name,
    )

    cand_mean = float(cand_report["aggregate"]["mean_nauc"])
    inc_mean = float(inc_report["aggregate"]["mean_nauc"])
    inc_map = {(r["task_id"], r["seed"]): r["nauc"] for r in inc_report["runs"]}
    paired_deltas = [r["nauc"] - inc_map[(r["task_id"], r["seed"])] for r in cand_report["runs"]]
    delta_mean = sum(paired_deltas) / len(paired_deltas)
    d_lo, d_hi = evaluator._bootstrap_ci95(paired_deltas, statistic="mean")
    strict_improvement = cand_mean > inc_mean

    receipt = evaluator.build_optimiser_eval_receipt(
        cand_report,
        race_id=race_id,
        spec_version=spec_version,
        split="fresh_confirmation",
        sbean_sha256=prog.sha256,
        confirmation_salt=confirmation_salt,
        parent_id=parent_id or prog.header.parent,
        verifier_commit_sha=verifier_commit_sha,
    )
    # Compact convergence curve (<= 25 points) for live website visualisation.
    raw_curve = cand_report.get("convergence_curve") or []
    step_sz = max(1, len(raw_curve) // 20)
    compact_curve = [raw_curve[i] for i in range(0, len(raw_curve), step_sz)]
    if raw_curve and compact_curve[-1] != raw_curve[-1]:
        compact_curve.append(raw_curve[-1])

    receipt["accepted"] = strict_improvement
    receipt["strict_improvement"] = strict_improvement
    receipt["structural_checks_passed"] = True
    receipt["incumbent_name"] = inc_name
    receipt["incumbent_mean_nauc"] = round(inc_mean, 6)
    receipt["delta_vs_incumbent"] = round(delta_mean, 6)
    receipt["paired_delta_ci95"] = [round(d_lo, 6), round(d_hi, 6)]
    receipt["generation"] = int(generation)
    receipt["convergence_curve"] = compact_curve
    receipt["pr_number"] = int(pr_number)
    receipt["pr_head_sha"] = pr_head_sha
    receipt["profile"] = "sbean_v2_opt"
    receipt["confirmation_salt_source"] = "pr_head_sha:trusted_run_nonce"
    receipt["input_sha256"] = hashlib.sha256(candidate_path.read_bytes()).hexdigest()
    receipt["rejection_reason"] = (
        None
        if strict_improvement
        else f"Candidate mean NAUC {cand_mean:.6f} did not strictly beat reference incumbent {inc_name} ({inc_mean:.6f}) on identical fresh_confirmation suite."
    )
    return receipt


def sign_optimiser_receipt(
    *,
    verifier_root: Path,
    receipt_path: Path,
    keyring_path: Path,
    expected_pr_number: int,
    expected_head_sha: str,
    expected_verifier_sha: str,
    out_path: Path,
) -> dict[str, Any]:
    sys.path.insert(0, str(verifier_root.resolve()))
    from transparency.signing import ALG_HYBRID, load_keyring, sign_receipt, verify_receipt_signature

    rec = json.loads(receipt_path.read_text(encoding="utf-8"))
    if rec.get("schema_version") != "rtz-optimiser-eval-receipt-v1":
        raise ValueError("Unexpected receipt schema_version")
    if rec.get("dimension") != "optimiser_benchmark" or rec.get("proof_verified") is not False:
        raise ValueError("Receipt violates empirical-only isolation policy")
    if rec.get("accepted") is not True or rec.get("strict_improvement") is not True:
        raise ValueError("Refusing to sign non-accepted empirical receipt")
    if int(rec.get("pr_number") or 0) != expected_pr_number:
        raise ValueError("Receipt pr_number mismatch")
    if str(rec.get("pr_head_sha") or "").lower() != expected_head_sha.lower():
        raise ValueError("Receipt pr_head_sha mismatch")
    if str(rec.get("verifier_commit_sha") or "").lower() != expected_verifier_sha.lower():
        raise ValueError("Receipt verifier_commit_sha mismatch")

    ed_pem = os.environ.get("RTZ_VERIFIER_ED25519_PRIVATE_KEY_PEM", "").strip()
    pq_pem = os.environ.get("RTZ_VERIFIER_ML_DSA_65_PRIVATE_KEY_PEM", "").strip()
    if not ed_pem or not pq_pem:
        raise RuntimeError("Missing RTZ_VERIFIER_ED25519_PRIVATE_KEY_PEM or RTZ_VERIFIER_ML_DSA_65_PRIVATE_KEY_PEM")

    keyring = load_keyring(keyring_path)
    ed_key_id = "rtz-ci-verifier-ed25519-v1"
    pq_key_id = "rtz-ci-verifier-mldsa65-v1"
    with tempfile.TemporaryDirectory() as td:
        ed_path = Path(td) / "ed.pem"
        pq_path = Path(td) / "pq.pem"
        ed_path.write_text(ed_pem + "\n", encoding="utf-8")
        pq_path.write_text(pq_pem + "\n", encoding="utf-8")
        os.chmod(ed_path, 0o600)
        os.chmod(pq_path, 0o600)
        signed = sign_receipt(
            rec,
            ed_path,
            ed_key_id,
            algorithm=ALG_HYBRID,
            pq_private_key_path=pq_path,
            pq_key_id=pq_key_id,
        )
    ok, err = verify_receipt_signature(signed, keyring, required_role="verifier")
    if not ok:
        raise RuntimeError(f"Self-check signature verification failed: {err}")
    out_path.write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return signed


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate or sign a .sbean v2 (#@kind opt) PR candidate.")
    sub = parser.add_subparsers(dest="cmd", required=False)

    def _add_eval_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--verifier-root", required=True, type=Path)
        p.add_argument("--screen-report", required=True, type=Path)
        p.add_argument("--candidate-dir", required=True, type=Path)
        p.add_argument("--pr-number", required=True, type=int)
        p.add_argument("--pr-head-sha", required=True)
        p.add_argument("--verifier-commit-sha", required=True)
        p.add_argument("--run-nonce", required=True)
        p.add_argument("--out", required=True, type=Path)

    p_eval = sub.add_parser("evaluate", help="Evaluate screened optimiser candidate vs incumbent.")
    _add_eval_args(p_eval)

    p_sign = sub.add_parser("sign-receipt", help="Sign accepted empirical receipt with hybrid PQ keys.")
    p_sign.add_argument("--verifier-root", required=True, type=Path)
    p_sign.add_argument("--receipt", required=True, type=Path)
    p_sign.add_argument("--keyring", required=True, type=Path)
    p_sign.add_argument("--expected-pr-number", required=True, type=int)
    p_sign.add_argument("--expected-head-sha", required=True)
    p_sign.add_argument("--expected-verifier-sha", required=True)
    p_sign.add_argument("--out", required=True, type=Path)

    # Backwards-compatible invocation without subcommand defaults to `evaluate`.
    argv = sys.argv[1:]
    if argv and argv[0] not in ("evaluate", "sign-receipt", "-h", "--help"):
        argv = ["evaluate", *argv]
    args = parser.parse_args(argv)

    if args.cmd == "sign-receipt":
        sign_optimiser_receipt(
            verifier_root=args.verifier_root,
            receipt_path=args.receipt,
            keyring_path=args.keyring,
            expected_pr_number=args.expected_pr_number,
            expected_head_sha=args.expected_head_sha,
            expected_verifier_sha=args.expected_verifier_sha,
            out_path=args.out,
        )
        return 0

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
    # Exit 0 whenever evaluation itself ran cleanly (accepted=false is reported explicitly
    # so Job 2 can post a rejection summary without ever signing/merging!).
    return 0 if res.get("structural_checks_passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
