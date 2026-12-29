#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for content-addressed PR verification cache keys and sweep queue classification."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_pr_verification as rpv  # noqa: E402
import sweep_open_prs as sweep  # noqa: E402

V_SHA_1 = "1" * 40
V_SHA_2 = "2" * 40
CANON_1 = "a" * 64
CANON_2 = "b" * 64


def _pr(number: int, head_sha: str, *, draft: bool = False, base: str = "main") -> dict:
    return {"number": number, "draft": draft, "head": {"sha": head_sha}, "base": {"ref": base}}


def _check(conclusion: str = "success", status: str = "completed") -> dict:
    return {
        "name": sweep.REQUIRED_SCREEN_CHECK,
        "status": status,
        "conclusion": conclusion,
        "started_at": "2026-12-29T12:00:00Z",
    }


class TestVerificationCacheKey(unittest.TestCase):
    def test_deterministic_and_sensitive_to_every_tuple_field(self) -> None:
        base = rpv.compute_verification_cache_key(
            verifier_commit_sha=V_SHA_1,
            race_id="H07",
            spec_version=1,
            case_id="H07-1",
            canonical_sbean_sha256=CANON_1,
        )
        same = rpv.compute_verification_cache_key(
            verifier_commit_sha=V_SHA_1.upper(),
            race_id="H07",
            spec_version=1,
            case_id="H07-1",
            canonical_sbean_sha256=CANON_1.upper(),
        )
        self.assertEqual(base, same)
        self.assertNotEqual(
            base,
            rpv.compute_verification_cache_key(
                verifier_commit_sha=V_SHA_2, race_id="H07", spec_version=1, case_id="H07-1", canonical_sbean_sha256=CANON_1
            ),
        )
        self.assertNotEqual(
            base,
            rpv.compute_verification_cache_key(
                verifier_commit_sha=V_SHA_1, race_id="H08", spec_version=1, case_id="H07-1", canonical_sbean_sha256=CANON_1
            ),
        )
        self.assertNotEqual(
            base,
            rpv.compute_verification_cache_key(
                verifier_commit_sha=V_SHA_1, race_id="H07", spec_version=2, case_id="H07-1", canonical_sbean_sha256=CANON_1
            ),
        )
        self.assertNotEqual(
            base,
            rpv.compute_verification_cache_key(
                verifier_commit_sha=V_SHA_1, race_id="H07", spec_version=1, case_id="H07-2", canonical_sbean_sha256=CANON_1
            ),
        )
        self.assertNotEqual(
            base,
            rpv.compute_verification_cache_key(
                verifier_commit_sha=V_SHA_1, race_id="H07", spec_version=1, case_id="H07-1", canonical_sbean_sha256=CANON_2
            ),
        )
        with self.assertRaises(ValueError):
            rpv.compute_verification_cache_key(
                verifier_commit_sha="short", race_id="H07", spec_version=1, case_id="H07-1", canonical_sbean_sha256=CANON_1
            )

    def test_cache_lookup_never_bypasses_lean_for_winning_candidates(self) -> None:
        ckey = rpv.compute_verification_cache_key(
            verifier_commit_sha=V_SHA_1,
            race_id="H07",
            spec_version=1,
            case_id="H07-1",
            canonical_sbean_sha256=CANON_1,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp)
            p = cdir / f"{ckey}.json"
            p.write_text(
                json.dumps({"cache_key": ckey, "accepted": False, "strict_improvement": False, "reason": "bad cost"}),
                encoding="utf-8",
            )
            hit = rpv.lookup_reusable_non_winning_cache(cdir, ckey)
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertFalse(hit["accepted"])

            # Accepted or winning entries MUST return None so Lean runs live.
            p.write_text(
                json.dumps({"cache_key": ckey, "accepted": True, "strict_improvement": True}),
                encoding="utf-8",
            )
            self.assertIsNone(rpv.lookup_reusable_non_winning_cache(cdir, ckey))

            # Symlink must be refused.
            sym = cdir / f"{'f' * 64}.json"
            sym.symlink_to(p)
            self.assertIsNone(rpv.lookup_reusable_non_winning_cache(cdir, "f" * 64))


class TestSweepClassificationAndPrioritization(unittest.TestCase):
    def test_classifies_all_five_categories_and_prioritizes_eligible(self) -> None:
        heads = {n: f"{n:040x}" for n in (1, 2, 3, 4, 5, 6, 7)}
        # PR 5 duplicates PR 2's head_sha; PR 4 duplicates PR 1's canonical submission;
        # PR 3 is superseded by live incumbent (cost 12 >= 12); PR 6 is draft (invalid);
        # PR 7 has already hit max_retries (resource_limit).
        heads[5] = heads[2]
        dispatched_payloads: list[dict] = []

        meta_map = {
            1: {"race_id": "H07", "spec_version": 1, "case_id": "H07-1", "claimed_cost": 8, "canonical_sbean_sha256": CANON_1},
            2: {"race_id": "H08", "spec_version": 1, "case_id": "H08-1", "claimed_cost": 10, "canonical_sbean_sha256": CANON_2},
            3: {"race_id": "H07", "spec_version": 1, "case_id": "H07-1", "claimed_cost": 12, "canonical_sbean_sha256": "c" * 64},
            4: {"race_id": "H07", "spec_version": 1, "case_id": "H07-1", "claimed_cost": 8, "canonical_sbean_sha256": CANON_1},
            5: {"race_id": "H08", "spec_version": 1, "case_id": "H08-1", "claimed_cost": 9, "canonical_sbean_sha256": "d" * 64},
        }

        def fake_http(method: str, url: str, _tok: str, payload=None):
            if method == "GET" and "/pulls?state=open" in url:
                return 200, [
                    _pr(7, heads[7]),
                    _pr(6, heads[6], draft=True),
                    _pr(5, heads[5]),
                    _pr(4, heads[4]),
                    _pr(3, heads[3]),
                    _pr(2, heads[2]),
                    _pr(1, heads[1]),
                ]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {
                    "workflow_runs": [
                        # PR 1 already had 1 attempt; PR 2 has 0 attempts -> PR 2 dispatches FIRST!
                        {"head_sha": heads[1], "display_title": f"Verify PR #1 ({heads[1]})", "status": "completed", "conclusion": "failure"},
                        {"head_sha": heads[7], "display_title": f"Verify PR #7 ({heads[7]})", "status": "completed", "conclusion": "failure"},
                        {"head_sha": heads[7], "display_title": f"Verify PR #7 ({heads[7]})", "status": "completed", "conclusion": "failure"},
                    ]
                }
            if "/files?" in url:
                return 200, [{"filename": "submissions/H07/v1/x/candidate.sbean"}]
            if "/check-runs?" in url:
                return 200, {"check_runs": [_check("success")]}
            if "/comments?" in url:
                return 200, []
            if method == "POST" and url.endswith("/dispatches"):
                dispatched_payloads.append(payload)
                return 204, None
            raise AssertionError(f"Unexpected {method} {url}")

        res = sweep.sweep_open_prs(
            token="tok",
            max_dispatches=1,
            max_retries=2,
            live_incumbents={("H07", 1, "H07-1"): 12},
            pr_metadata_fn=lambda pr: meta_map.get(pr["number"]),
            http_fn=fake_http,
        )
        # PR 2 (0 prior attempts) prioritized ahead of PR 1 (1 prior attempt), capped at max_dispatches=1!
        self.assertEqual(res["dispatched"], [2])
        cls_by_pr = {d["pr_number"]: d["classification"] for d in res["decisions"]}
        self.assertEqual(cls_by_pr[2], "eligible_stalled")
        self.assertEqual(cls_by_pr[1], "resource_limit")
        self.assertEqual(cls_by_pr[3], "superseded_by_live_incumbent")
        self.assertEqual(cls_by_pr[4], "duplicate_of_earlier_pr")
        self.assertEqual(cls_by_pr[5], "duplicate_of_earlier_pr")
        self.assertEqual(cls_by_pr[6], "invalid")
        self.assertEqual(cls_by_pr[7], "resource_limit")
        self.assertEqual(
            res["queue_summary"],
            {
                "total_open": 7,
                "by_classification": {
                    "eligible_stalled": 1,
                    "superseded_by_live_incumbent": 1,
                    "duplicate_of_earlier_pr": 2,
                    "resource_limit": 2,
                    "invalid": 1,
                },
                "dispatched_count": 1,
                "eligible_remaining_count": 1,
            },
        )


if __name__ == "__main__":
    unittest.main()
