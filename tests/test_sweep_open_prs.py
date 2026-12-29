#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sweep_open_prs as sweep  # noqa: E402

SHA_A = "a" * 40
SHA_B = "b" * 40


def _pr(number: int, head_sha: str, *, draft: bool = False, base: str = "main") -> dict:
    return {
        "number": number,
        "draft": draft,
        "head": {"sha": head_sha},
        "base": {"ref": base},
    }


def _check(conclusion: str = "success", status: str = "completed") -> dict:
    return {
        "name": sweep.REQUIRED_SCREEN_CHECK,
        "status": status,
        "conclusion": conclusion,
        "started_at": "2026-12-29T12:00:00Z",
    }


class TestSweepOpenPRs(unittest.TestCase):
    def test_dispatches_stalled_submission_pr_only(self) -> None:
        dispatches: list[dict] = []
        seen_tokens: list[tuple[str, str, str]] = []

        def fake_http(method: str, url: str, used_token: str, payload=None):
            seen_tokens.append((method, url, used_token))
            if method == "GET" and "/pulls?state=open" in url:
                return 200, [
                    _pr(116, SHA_A),
                    _pr(200, SHA_B, draft=True),
                    _pr(201, SHA_B),
                    _pr(202, SHA_B),
                ]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {
                    "workflow_runs": [
                        {"head_sha": SHA_A, "status": "completed", "conclusion": "cancelled", "display_title": "PR #116"},
                    ]
                }
            if method == "GET" and url.endswith("/pulls/116/files?per_page=100"):
                return 200, [{"filename": "submissions/CL13/v1/sub-1/candidate.sbean"}]
            if method == "GET" and url.endswith("/pulls/201/files?per_page=100"):
                return 200, [
                    {"filename": "submissions/CL13/v1/sub-2/candidate.sbean"},
                    {"filename": "scripts/pr_publish_gate.py"},
                ]
            if method == "GET" and url.endswith("/pulls/202/files?per_page=100"):
                return 200, [{"filename": "submissions/CL13/v1/sub-3/candidate.sbean"}]
            if method == "GET" and f"/commits/{SHA_A}/check-runs" in url:
                return 200, {"check_runs": [_check("success")]}
            if method == "GET" and f"/commits/{SHA_B}/check-runs" in url:
                return 200, {"check_runs": [_check("failure")]}
            if method == "GET" and url.endswith("/issues/116/comments?per_page=100"):
                return 200, []
            if method == "POST" and url.endswith(f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/dispatches"):
                dispatches.append(payload)
                return 204, None
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        res = sweep.sweep_open_prs(
            token="read-tok-secret",
            dispatch_token="dispatch-tok-secret",
            http_fn=fake_http,
        )
        self.assertEqual(res["dispatched"], [116])
        self.assertEqual(
            dispatches,
            [{"ref": "main", "inputs": {"pr_number": "116", "expected_head_sha": SHA_A}}],
        )
        self.assertTrue(all(tok == "read-tok-secret" for m, u, tok in seen_tokens if m == "GET" and "/check-runs" in u))
        self.assertTrue(all(tok == "dispatch-tok-secret" for m, u, tok in seen_tokens if m == "GET" and "/check-runs" not in u))
        self.assertEqual([tok for m, _u, tok in seen_tokens if m == "POST"], ["dispatch-tok-secret"])
        self.assertEqual(
            sweep._redact("boom read-tok-secret and dispatch-tok-secret", ("read-tok-secret", "dispatch-tok-secret")),
            "boom [REDACTED] and [REDACTED]",
        )
        reasons = {d["pr_number"]: d.get("reason") for d in res["decisions"]}
        self.assertEqual(reasons[200], "draft")
        self.assertEqual(reasons[201], "non_submission_path:scripts/pr_publish_gate.py")
        self.assertEqual(reasons[202], "screen_check_not_success")

    def test_skips_running_and_rejected_same_head_but_allows_new_head(self) -> None:
        sha_c = "c" * 40

        def fake_http(method: str, url: str, _token: str, payload=None):
            if method == "GET" and "/pulls?state=open" in url:
                return 200, [_pr(10, SHA_A), _pr(11, sha_c), _pr(12, SHA_B)]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {
                    "workflow_runs": [
                        {"head_sha": SHA_A, "status": "in_progress", "pull_requests": [{"number": 10}]},
                    ]
                }
            if "/files?" in url:
                return 200, [{"filename": "submissions/O02/v1/x/candidate.sbean"}]
            if "/check-runs?" in url:
                return 200, {"check_runs": [_check("success")]}
            if url.endswith("/issues/11/comments?per_page=100"):
                return 200, [{
                    "user": {"login": "github-actions[bot]"},
                    "body": (
                        "### Race to Zero Automated Verification Summary\n"
                        f"- PR head SHA: `{sha_c}`\n"
                        "- Accepted by Lean 4.14.0: `false`\n"
                    )
                }]
            if url.endswith("/issues/12/comments?per_page=100"):
                # Spoofed comment from non-bot user + rejection for SHA_A (not SHA_B) must BOTH allow SHA_B dispatch!
                return 200, [
                    {
                        "user": {"login": "random-attacker"},
                        "body": (
                            "### Race to Zero Automated Verification Summary\n"
                            f"- PR head SHA: `{SHA_B}`\n"
                            "- Accepted by Lean 4.14.0: `false`\n"
                        ),
                    },
                    {
                        "user": {"login": "race-to-zero-publisher[bot]"},
                        "body": (
                            "### Race to Zero Automated Verification Summary\n"
                            f"- PR head SHA: `{SHA_A}`\n"
                            "- Publication status: `not merged (gate predicates not met)`\n"
                        ),
                    },
                ]
            if method == "POST" and url.endswith("/dispatches"):
                return 204, None
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        res = sweep.sweep_open_prs(token="tok-secret", http_fn=fake_http)
        self.assertEqual(res["dispatched"], [12])
        reasons = {d["pr_number"]: d.get("reason") for d in res["decisions"]}
        self.assertEqual(reasons[10], "already_running")
        self.assertEqual(reasons[11], "already_rejected_for_head")

    def test_respects_max_retries_cap(self) -> None:
        def fake_http(method: str, url: str, _token: str, payload=None):
            if method == "GET" and "/pulls?state=open" in url:
                return 200, [_pr(99, SHA_A)]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {
                    "workflow_runs": [
                        # workflow_dispatch runs carry main's SHA in head_sha and the PR SHA in display_title via run-name:
                        {"head_sha": SHA_B, "display_title": f"Verify PR #99 ({SHA_A})", "status": "completed", "conclusion": "failure"},
                        {"head_sha": SHA_B, "display_title": f"Verify PR #99 ({SHA_A})", "status": "completed", "conclusion": "cancelled"},
                        {"head_sha": SHA_B, "display_title": f"Verify PR #99 ({SHA_A})", "status": "completed", "conclusion": "failure"},
                    ]
                }
            if "/files?" in url:
                return 200, [{"filename": "submissions/O02/v1/x/candidate.sbean"}]
            if "/check-runs?" in url:
                return 200, {"check_runs": [_check("success")]}
            if "/comments?" in url:
                return 200, []
            raise AssertionError(f"Must NOT dispatch past max retries: {method} {url}")

        res = sweep.sweep_open_prs(token="tok-secret", max_retries=3, http_fn=fake_http)
        self.assertEqual(res["dispatched"], [])
        self.assertEqual(res["decisions"][0]["reason"], "max_retries_reached")
        self.assertEqual(len(res["warnings"]), 1)

    def test_re_dispatches_after_verifier_upgrade_and_skips_current_verifier_rejection(self) -> None:
        old_v = "1" * 40
        new_v = "2" * 40
        dispatches: list[dict] = []

        def fake_http(method: str, url: str, _token: str, payload=None):
            if method == "GET" and "/pulls?state=open" in url:
                return 200, [_pr(150, SHA_A), _pr(151, SHA_B)]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {"workflow_runs": []}
            if "/files?" in url:
                return 200, [{"filename": "submissions/A03/v1/x/candidate.sbean"}]
            if "/check-runs?" in url:
                return 200, {"check_runs": [_check("success")]}
            if url.endswith("/issues/150/comments?per_page=100"):
                return 200, [{
                    "user": {"login": "github-actions[bot]"},
                    "body": (
                        "### Race to Zero Automated Verification Summary\n"
                        f"- PR head SHA: `{SHA_A}`\n"
                        f"- Verifier commit: `{old_v}`\n"
                        "- Accepted by Lean 4.14.0: `False`\n"
                    ),
                }]
            if url.endswith("/issues/151/comments?per_page=100"):
                return 200, [{
                    "user": {"login": "github-actions[bot]"},
                    "body": (
                        "### Race to Zero Automated Verification Summary\n"
                        f"- PR head SHA: `{SHA_B}`\n"
                        f"- Verifier commit: `{new_v}`\n"
                        "- Accepted by Lean 4.14.0: `False`\n"
                    ),
                }]
            if method == "POST" and url.endswith("/dispatches"):
                dispatches.append(payload)
                return 204, None
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        res = sweep.sweep_open_prs(token="tok-secret", current_verifier_ref=new_v, http_fn=fake_http)
        self.assertEqual(res["dispatched"], [150])
        self.assertEqual(
            dispatches,
            [{"ref": "main", "inputs": {"pr_number": "150", "expected_head_sha": SHA_A, "verifier_ref": new_v}}],
        )
        reasons = {d["pr_number"]: d.get("reason") for d in res["decisions"]}
        self.assertEqual(reasons[151], "already_rejected_for_head")

    def test_paginates_open_prs_across_multiple_pages(self) -> None:
        def fake_http(method: str, url: str, _token: str, payload=None):
            if method == "GET" and "&page=1" in url and "/pulls?" in url:
                # 100 draft PRs on page 1 -> forces fetch of page 2.
                return 200, [_pr(i, SHA_A, draft=True) for i in range(1, 101)]
            if method == "GET" and "&page=2" in url and "/pulls?" in url:
                return 200, [_pr(250, SHA_B)]
            if method == "GET" and f"/workflows/{sweep.VERIFY_WORKFLOW_FILE}/runs" in url:
                return 200, {"workflow_runs": []}
            if url.endswith("/pulls/250/files?per_page=100"):
                return 200, [{"filename": "submissions/C05/v1/x/candidate.sbean"}]
            if f"/commits/{SHA_B}/check-runs" in url:
                return 200, {"check_runs": [_check("success")]}
            if url.endswith("/issues/250/comments?per_page=100"):
                return 200, []
            if method == "POST" and url.endswith("/dispatches"):
                return 204, None
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        res = sweep.sweep_open_prs(token="tok-secret", http_fn=fake_http)
        self.assertEqual(res["open_pr_count"], 101)
        self.assertEqual(res["dispatched"], [250])

    def test_workflow_trigger_safety(self) -> None:
        vp = (REPO_ROOT / ".github" / "workflows" / "verify-and-publish.yml").read_text(encoding="utf-8")
        self.assertIn("run-name:", vp)
        self.assertIn("expected_head_sha", vp)
        wf = (REPO_ROOT / ".github" / "workflows" / "sweep-open-prs.yml").read_text(encoding="utf-8")
        active = "\n".join(ln for ln in wf.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("schedule:", active)
        self.assertIn('cron: "*/15 * * * *"', active)
        self.assertNotIn("pull_request_target", active)
        self.assertNotIn("issue_comment", active)
        self.assertNotIn("discussion_comment", active)


if __name__ == "__main__":
    unittest.main()
