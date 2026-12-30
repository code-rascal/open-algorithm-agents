#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Isolated trusted evaluator & hybrid-PQ receipt signer for RSI@home Alpha `.sbean` v2 (`#@kind opt`) PRs.

Alpha-r3 guarantees:
  - Dynamic incumbent resolution from authenticated research-archive ledger events
    (`resolve_race_incumbent`), bootstrapping from `opt_metropolis_v1` only when no
    confirmed community incumbent exists for `(race_id, spec_version)`.
  - Independent verification of the incumbent `.sbean` artifact before evaluation.
  - Identical freshly salted confirmation suite, seeds, and budget across candidate,
    active incumbent, AND strong conventional baselines (`uniform_random`,
    `local_search`, `simulated_annealing` on `OPT-01..OPT-04`).
  - Frozen statistical acceptance policy (`rtz-rsi-acceptance-v1`) producing four
    distinct classifications: `confirmed_improvement` (advances incumbent),
    `archived_inconclusive` (retained in research archive without advancing incumbent),
    `rejected_non_improving`, and `rejected_invalid`.
  - Derived lineage generation, circular-ancestry rejection, and duplicate SHA-256 checks.
  - Canonical `compute_receipt_sha256` bound uniformly across evaluation, signing,
    publication, and replay recovery.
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
    ledger_path: Path | None = None,
    submissions_root: Path | None = None,
    submission_id: str | None = None,
    evaluation_id: str | None = None,
    evaluation_purpose: str = "initial_pr_evaluation",
    reevaluation_reason: str | None = None,
    budget_evals: int | None = None,
    wall_budget_s: float = 15.0,
    seeds: tuple[int, ...] | None = None,
    parent_id: str | None = None,
) -> dict[str, Any]:
    sys.path.insert(0, str(verifier_root.resolve()))
    from optimisers import acceptance, benchmarks, evaluator, library, obean, verify

    if evaluation_purpose not in ("initial_pr_evaluation", "explicit_reevaluation"):
        raise ValueError(f"Unsupported evaluation_purpose: {evaluation_purpose!r}")
    if evaluation_purpose == "explicit_reevaluation" and not (reevaluation_reason or "").strip():
        raise ValueError("explicit_reevaluation requires a non-empty reevaluation_reason.")

    contracts, contract_sha = acceptance.load_rsi_contracts(
        verifier_root / "challenges" / "rsi_at_home" / "contracts.json"
    )
    race_cfg = acceptance.get_race_contract(contracts, race_id, spec_version)
    pol = contracts.get("acceptance_policy") or {}
    eval_id = evaluation_id or f"eval-pr{pr_number}-{pr_head_sha[:12]}-{run_nonce}"
    base_meta = {
        "schema_version": "rtz-optimiser-eval-receipt-v1",
        "dimension": "optimiser_benchmark",
        "proof_verified": False,
        "eligible_for_algorithm_record": False,
        "autonomous_production_promotion_allowed": False,
        "contract_revision": str(contracts.get("suite_revision") or "alpha-r3"),
        "contract_sha256": contract_sha,
        "evaluator_commit_sha": verifier_commit_sha,
        "verifier_commit_sha": verifier_commit_sha,
        "evaluation_id": eval_id,
        "evaluation_purpose": evaluation_purpose,
        "reevaluation_reason": reevaluation_reason,
        "race_id": race_id,
        "spec_version": int(spec_version),
        "pr_number": int(pr_number),
        "pr_head_sha": pr_head_sha,
        "profile": "sbean_v2_opt",
    }

    src_text = candidate_path.read_text(encoding="utf-8")
    vrep = verify.verify_optimiser_submission(
        src_text, replay_lean=False, allow_legacy_obean=False
    )
    if not vrep.get("structural_checks_passed"):
        out = {
            **base_meta,
            "accepted": False,
            "eligible_for_research_archive": False,
            "strict_improvement": False,
            "advances_incumbent": False,
            "classification": "rejected_invalid",
            "classification_reasons": ["structural_checks_failed"],
            "structural_checks_passed": False,
            "verification": vrep,
            "errors": [
                f"{k}: {v['detail']}"
                for k, v in (vrep.get("verified_properties") or {}).items()
                if v.get("status") == "failed"
            ],
        }
        out["receipt_sha256"] = acceptance.compute_receipt_sha256(out)
        return out

    prog = obean.parse_optimiser_source(src_text, allow_legacy_obean=False)
    if prog.header.race != race_id or prog.header.spec_version != spec_version:
        out = {
            **base_meta,
            "accepted": False,
            "eligible_for_research_archive": False,
            "strict_improvement": False,
            "advances_incumbent": False,
            "classification": "rejected_invalid",
            "classification_reasons": ["header_race_or_version_mismatch"],
            "structural_checks_passed": False,
            "errors": [
                f"Header mismatch: .sbean ({prog.header.race} v{prog.header.spec_version}) != PR ({race_id} v{spec_version})."
            ],
        }
        out["receipt_sha256"] = acceptance.compute_receipt_sha256(out)
        return out

    ledger_events = acceptance.load_ledger_events(ledger_path) if ledger_path else []
    sub_id_eff = submission_id or prog.header.name
    cand_opt_id = f"{race_id.lower()}-{sub_id_eff}"
    inc = acceptance.resolve_race_incumbent(
        ledger_events,
        race_id,
        spec_version,
        submissions_root=submissions_root,
        contracts=contracts,
    )
    eff_parent = parent_id or prog.header.parent or inc["incumbent_id"]
    lineage = acceptance.derive_and_validate_lineage(
        ledger_events,
        race_id=race_id,
        spec_version=spec_version,
        parent_id=eff_parent,
        candidate_sbean_sha256=prog.sha256,
        candidate_optimiser_id=cand_opt_id,
    )

    eff_budget = int(budget_evals if budget_evals is not None else race_cfg.get("budget_evals") or 80)
    eff_seeds = tuple(int(s) for s in (seeds if seeds is not None else (race_cfg.get("confirmation_seeds") or [100, 101, 102, 103, 104])))
    kw: dict[str, Any] = {}
    if race_id == "OPT-05":
        kw = {
            "inner_budget_evals": int(race_cfg.get("inner_budget_evals") or 16),
            "inner_seeds": (0, 1),
            "max_nested_evals": int(race_cfg.get("max_nested_evals") or 4800),
        }

    # Post-commitment confirmation salt derived from PR head SHA + trusted run nonce.
    confirmation_salt = f"{pr_head_sha}:{run_nonce}"
    conf_suite = benchmarks.get_race_suite(
        race_id,
        "fresh_confirmation",
        seed=int(pr_number),
        confirmation_salt=confirmation_salt,
        **kw,
    )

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
        lambda sp, *, seed=0, b=eff_budget, _t=inc["sbean_text"]: obean.SbeanOptimiser(
            _t, sp, seed=seed, budget_evals=b, allow_legacy_obean=False
        ),
        conf_suite,
        budget_evals=eff_budget,
        wall_budget_s=wall_budget_s,
        seeds=eff_seeds,
        optimiser_name=inc["incumbent_id"],
    )

    conventional_controls: dict[str, dict[str, Any]] = {}
    if race_id != "OPT-05":
        for cname in (contracts.get("conventional_controls") or ["uniform_random", "local_search", "simulated_annealing"]):
            crep = evaluator.evaluate_optimiser(
                lambda sp, *, seed=0, _n=cname: library.get_optimiser(_n, sp, seed=seed),
                conf_suite,
                budget_evals=eff_budget,
                wall_budget_s=wall_budget_s,
                seeds=eff_seeds,
                optimiser_name=cname,
            )
            conventional_controls[cname] = {
                "mean_nauc": crep["aggregate"]["mean_nauc"],
                "ci95": [crep["multi_seed_summary"]["ci95_low"], crep["multi_seed_summary"]["ci95_high"]],
            }

    min_delta = float(race_cfg.get("min_nauc_delta") or contracts.get("min_nauc_delta") or 0.01)
    paired_stats = acceptance.compute_paired_statistics(
        cand_report,
        inc_report,
        alpha_pair=float(pol.get("alpha_pair_two_sided") or 0.02),
        alpha_task=float(pol.get("alpha_task_cluster_two_sided") or 0.05),
        resamples=int(pol.get("bootstrap_resamples") or 2000),
    )
    verdict = acceptance.classify_evaluation(
        paired_stats,
        structural_ok=True,
        is_duplicate=bool(lineage["is_duplicate"]),
        lineage_ok=bool(lineage["lineage_ok"]),
        min_nauc_delta=min_delta,
        max_single_family_regression=float(pol.get("max_single_family_regression") or 0.15),
        lineage_error=lineage.get("lineage_error"),
        duplicate_of=lineage.get("duplicate_of"),
    )

    receipt = evaluator.build_optimiser_eval_receipt(
        cand_report,
        race_id=race_id,
        spec_version=spec_version,
        split="fresh_confirmation",
        sbean_sha256=prog.sha256,
        confirmation_salt=confirmation_salt,
        parent_id=lineage["parent_id"],
        verifier_commit_sha=verifier_commit_sha,
    )
    # Compact convergence curve (<= 25 points) preserving real measured trajectory.
    raw_curve = cand_report.get("convergence_curve") or []
    step_sz = max(1, len(raw_curve) // 20)
    compact_curve = [raw_curve[i] for i in range(0, len(raw_curve), step_sz)]
    if raw_curve and compact_curve[-1] != raw_curve[-1]:
        compact_curve.append(raw_curve[-1])

    cand_mean = float(cand_report["aggregate"]["mean_nauc"])
    inc_mean = float(inc_report["aggregate"]["mean_nauc"])
    receipt.update({
        **base_meta,
        "optimiser_name": prog.header.name,
        "sbean_sha256": prog.sha256,
        "input_sha256": hashlib.sha256(candidate_path.read_bytes()).hexdigest(),
        "parent_id": lineage["parent_id"],
        "generation": int(lineage["generation"]),
        "lineage_ok": bool(lineage["lineage_ok"]),
        "is_duplicate": bool(lineage["is_duplicate"]),
        "duplicate_of": lineage.get("duplicate_of"),
        "incumbent_id": inc["incumbent_id"],
        "incumbent_name": inc["incumbent_id"],
        "incumbent_source": inc["incumbent_source"],
        "incumbent_generation": int(inc["generation"]),
        "incumbent_sbean_sha256": inc["sbean_sha256"],
        "incumbent_mean_nauc": round(inc_mean, 6),
        "delta_vs_incumbent": paired_stats["mean_delta"],
        "paired_delta_ci95": paired_stats["pair_ci95"],
        "paired_statistics": paired_stats,
        "conventional_controls": conventional_controls,
        "min_nauc_delta_required": min_delta,
        "classification": verdict["classification"],
        "classification_reasons": verdict["reasons"],
        "advances_incumbent": bool(verdict["advances_incumbent"]),
        "eligible_for_research_archive": bool(verdict["eligible_for_research_archive"]),
        "accepted": bool(verdict["eligible_for_research_archive"]),
        "strict_improvement": bool(verdict["advances_incumbent"]),
        "structural_checks_passed": True,
        "convergence_curve": compact_curve,
        "confirmation_salt_source": "pr_head_sha:trusted_run_nonce",
        "rejection_reason": (
            None
            if verdict["eligible_for_research_archive"]
            else f"{verdict['classification']}: {'; '.join(verdict['reasons'])} "
                 f"(cand={cand_mean:.6f} vs incumbent {inc['incumbent_id']}={inc_mean:.6f})."
        ),
    })
    # Recompute canonical digest strictly over the COMPLETE final payload.
    receipt["receipt_sha256"] = acceptance.compute_receipt_sha256(receipt)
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
    from optimisers.acceptance import compute_receipt_sha256
    from transparency.signing import ALG_HYBRID, load_keyring, sign_receipt, verify_receipt_signature

    rec = json.loads(receipt_path.read_text(encoding="utf-8"))
    if rec.get("schema_version") != "rtz-optimiser-eval-receipt-v1":
        raise ValueError("Unexpected receipt schema_version")
    if rec.get("dimension") != "optimiser_benchmark" or rec.get("proof_verified") is not False:
        raise ValueError("Receipt violates empirical-only isolation policy")
    if rec.get("eligible_for_research_archive") is not True or rec.get("accepted") is not True:
        raise ValueError("Refusing to sign non-archive-eligible empirical receipt")
    if rec.get("classification") not in ("confirmed_improvement", "archived_inconclusive"):
        raise ValueError(f"Refusing to sign receipt with classification={rec.get('classification')!r}")
    if int(rec.get("pr_number") or 0) != expected_pr_number:
        raise ValueError("Receipt pr_number mismatch")
    if str(rec.get("pr_head_sha") or "").lower() != expected_head_sha.lower():
        raise ValueError("Receipt pr_head_sha mismatch")
    if str(rec.get("verifier_commit_sha") or "").lower() != expected_verifier_sha.lower():
        raise ValueError("Receipt verifier_commit_sha mismatch")
    expected_sha = compute_receipt_sha256(rec)
    if str(rec.get("receipt_sha256") or "").lower() != expected_sha:
        raise ValueError(f"Receipt SHA-256 tamper detected: {rec.get('receipt_sha256')} != {expected_sha}")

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

    p_eval = sub.add_parser("evaluate", help="Evaluate screened optimiser candidate vs active incumbent.")
    p_eval.add_argument("--verifier-root", required=True, type=Path)
    p_eval.add_argument("--screen-report", required=True, type=Path)
    p_eval.add_argument("--candidate-dir", required=True, type=Path)
    p_eval.add_argument("--pr-number", required=True, type=int)
    p_eval.add_argument("--pr-head-sha", required=True)
    p_eval.add_argument("--verifier-commit-sha", required=True)
    p_eval.add_argument("--run-nonce", required=True)
    p_eval.add_argument("--ledger-path", type=Path, default=None)
    p_eval.add_argument("--submissions-root", type=Path, default=None)
    p_eval.add_argument("--evaluation-id", default=None)
    p_eval.add_argument("--evaluation-purpose", default="initial_pr_evaluation")
    p_eval.add_argument("--reevaluation-reason", default=None)
    p_eval.add_argument("--out", required=True, type=Path)

    p_sign = sub.add_parser("sign-receipt", help="Sign archive-eligible empirical receipt with hybrid PQ keys.")
    p_sign.add_argument("--verifier-root", required=True, type=Path)
    p_sign.add_argument("--receipt", required=True, type=Path)
    p_sign.add_argument("--keyring", required=True, type=Path)
    p_sign.add_argument("--expected-pr-number", required=True, type=int)
    p_sign.add_argument("--expected-head-sha", required=True)
    p_sign.add_argument("--expected-verifier-sha", required=True)
    p_sign.add_argument("--out", required=True, type=Path)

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
        ledger_path=args.ledger_path,
        submissions_root=args.submissions_root,
        submission_id=str(screen.get("submission_id") or "") or None,
        evaluation_id=args.evaluation_id,
        evaluation_purpose=args.evaluation_purpose,
        reevaluation_reason=args.reevaluation_reason,
        parent_id=(screen.get("metadata") or {}).get("parent_id"),
    )
    args.out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if res.get("structural_checks_passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
