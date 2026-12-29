#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Self-healing GitHub Actions sweeper for stalled data-only submission PRs.

Pure Python 3.12+ stdlib. Runs on a schedule (`*/15 * * * *`) or manual
`workflow_dispatch` on trusted `main` (NEVER checks out PR code).

For every open, non-draft PR targeting `main`:
1. Verifies every changed file is strictly under `submissions/` (never touches
   engineering, workflow, policy, or mixed PRs).
2. Requires the read-only screening check-run
   `"Screen submission PR (read-only, no PR checkout)"` on `head.sha` to have
   completed with `conclusion == "success"`.
3. Skips PRs with an active (`queued` / `in_progress`) `verify-and-publish.yml`
   run matching the PR head SHA.
4. Skips PRs that already received an automated verification summary comment
   for the exact `head.sha` recording rejection (`Accepted by Lean 4.14.0: false`
   or `not merged (gate predicates not met)`), so rejected PRs do not spin
   until the contributor pushes a new commit.
5. Caps retries at `--max-retries` (default 3) per `head.sha`.
6. Dispatches `verify-and-publish.yml` on `main` with `{"pr_number": "<N>"}`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.request

DEFAULT_REPO = "race-to-zero/open-algorithm-agents"
REQUIRED_SCREEN_CHECK = "Screen submission PR (read-only, no PR checkout)"
SCREEN_WORKFLOW_FILE = "screen-submission.yml"
VERIFY_WORKFLOW_FILE = "verify-and-publish.yml"
DEFAULT_VERIFY_WORKFLOW_PATH = Path(__file__).resolve().parents[1] / ".github" / "workflows" / VERIFY_WORKFLOW_FILE
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_VERIFIER_REF_DEFAULT_RE = re.compile(r'verifier_ref:[\s\S]{0,240}?default:\s*"([0-9a-f]{40})"')


def _detect_pinned_verifier_ref(workflow_path: Path | None = DEFAULT_VERIFY_WORKFLOW_PATH) -> str | None:
    if workflow_path is None or not workflow_path.is_file():
        return None
    text = workflow_path.read_text(encoding="utf-8")
    m = _VERIFIER_REF_DEFAULT_RE.search(text)
    return m.group(1).lower() if m else None


def _redact(text: str, secrets: Sequence[str]) -> str:
    out = text
    for sec in secrets:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    return out


def _http_json(
    method: str,
    url: str,
    token: str,
    payload: Mapping[str, Any] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "rtz-sweep-open-prs/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"GitHub API {method} {url} failed: HTTP {exc.code}: {body}") from exc


def _is_submissions_only_files(files: Sequence[Mapping[str, Any]]) -> tuple[bool, str]:
    if not files:
        return False, "no_changed_files"
    for entry in files:
        filename = str(entry.get("filename") or "")
        prev = entry.get("previous_filename")
        if prev is not None:
            return False, f"rename_disallowed:{prev}->{filename}"
        if not filename.startswith("submissions/") or ".." in filename.split("/"):
            return False, f"non_submission_path:{filename}"
    return True, "ok"


def _screen_check_passed(check_runs: Sequence[Mapping[str, Any]]) -> bool:
    matches = [
        run for run in check_runs if str(run.get("name") or "") == REQUIRED_SCREEN_CHECK
    ]
    if not matches:
        return False
    # Use the latest matching check run if re-run.
    latest = max(matches, key=lambda r: str(r.get("started_at") or r.get("completed_at") or ""))
    return (
        str(latest.get("status") or "").lower() == "completed"
        and str(latest.get("conclusion") or "").lower() == "success"
    )


_TRUSTED_BOT_LOGINS = frozenset({"github-actions[bot]", "race-to-zero-publisher[bot]"})


def _already_rejected_for_head(
    comments: Sequence[Mapping[str, Any]],
    head_sha: str,
    *,
    current_verifier_ref: str | None = None,
) -> bool:
    head_marker = f"- PR head SHA: `{head_sha}`"
    verifier_marker = f"- Verifier commit: `{current_verifier_ref.lower()}`" if current_verifier_ref else None
    for comment in comments:
        user = comment.get("user") or {}
        login = str(user.get("login") or "").strip().lower() if isinstance(user, Mapping) else ""
        if login not in _TRUSTED_BOT_LOGINS:
            continue
        body = str(comment.get("body") or "")
        if "### Race to Zero Automated Verification Summary" not in body:
            continue
        if head_marker not in body:
            continue
        # Only treat a rejection as final if it was produced by the currently pinned verifier.
        if verifier_marker is not None and verifier_marker not in body:
            continue
        body_low = body.lower()
        if (
            "accepted by lean 4.14.0: `false`" in body_low
            or "not merged (gate predicates not met)" in body_low
        ):
            return True
    return False


def _matching_verify_runs(
    workflow_runs: Sequence[Mapping[str, Any]],
    *,
    pr_number: int,
    head_sha: str,
) -> list[Mapping[str, Any]]:
    matched: list[Mapping[str, Any]] = []
    for run in workflow_runs:
        run_head = str(run.get("head_sha") or "").lower()
        title = str(run.get("display_title") or "")
        title_low = title.lower()
        prs = run.get("pull_requests") or []
        pr_nums = {
            int(p["number"])
            for p in prs
            if isinstance(p, Mapping) and isinstance(p.get("number"), int)
        }
        if (
            run_head == head_sha
            or head_sha in title_low
            or pr_number in pr_nums
            or re.search(rf"\bPR\s*#{pr_number}\b", title, re.IGNORECASE)
        ):
            matched.append(run)
    return matched


def _verify_run_active(runs: Sequence[Mapping[str, Any]]) -> bool:
    return any(
        str(r.get("status") or "").lower() in {"queued", "in_progress", "waiting", "pending", "requested"}
        for r in runs
    )


def _classify_and_prioritize_decision(
    *,
    pr_number: int,
    head_sha: str,
    meta: Mapping[str, Any] | None,
    live_incumbents: Mapping[tuple[str, int, str | None], int] | None,
    seen_candidates: dict[tuple[str, int, str | None, str], int],
    seen_heads: dict[str, int],
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Classify duplicate or incumbent-superseded PRs without bypassing verification."""
    extra: dict[str, Any] = {}
    if meta and isinstance(meta, Mapping):
        rid = str(meta.get("race_id") or "").strip()
        sver_raw = meta.get("spec_version")
        sver = sver_raw if isinstance(sver_raw, int) and not isinstance(sver_raw, bool) else None
        cid_raw = meta.get("case_id")
        cid = None if cid_raw is None else str(cid_raw).strip()
        csha = str(meta.get("canonical_sbean_sha256") or "").strip().lower()
        cost_raw = meta.get("claimed_cost")
        cost = cost_raw if isinstance(cost_raw, int) and not isinstance(cost_raw, bool) else None
        if rid and sver is not None and cost is not None and live_incumbents is not None:
            inc = live_incumbents.get((rid, sver, cid))
            if inc is not None and cost >= inc:
                extra["live_incumbent_cost"] = inc
                extra["claimed_cost"] = cost
                return "superseded_by_live_incumbent", f"superseded_by_incumbent:{cost}>={inc}", extra
        if rid and sver is not None and csha:
            ckey = (rid, sver, cid, csha)
            if ckey in seen_candidates:
                extra["earlier_pr_number"] = seen_candidates[ckey]
                return "duplicate_of_earlier_pr", f"duplicate_of_pr_{seen_candidates[ckey]}", extra
            seen_candidates[ckey] = pr_number
    if head_sha in seen_heads:
        extra["earlier_pr_number"] = seen_heads[head_sha]
        return "duplicate_of_earlier_pr", f"duplicate_head_of_pr_{seen_heads[head_sha]}", extra
    seen_heads[head_sha] = pr_number
    return None, None, extra


def _screen_passed_from_workflow_runs(
    screen_runs: Sequence[Mapping[str, Any]],
    head_sha: str,
) -> bool | None:
    """Return True/False if a pull_request screen-submission.yml run exists for `head_sha`, else None."""
    matches = [
        run
        for run in screen_runs
        if isinstance(run, Mapping)
        and str(run.get("event") or "").lower() == "pull_request"
        and str(run.get("head_sha") or "").strip().lower() == head_sha
    ]
    if not matches:
        return None
    latest = max(
        matches,
        key=lambda r: (
            str(r.get("updated_at") or r.get("created_at") or ""),
            int(r["id"]) if isinstance(r.get("id"), int) and not isinstance(r.get("id"), bool) else 0,
        ),
    )
    return (
        str(latest.get("status") or "").lower() == "completed"
        and str(latest.get("conclusion") or "").lower() == "success"
    )


def sweep_open_prs(
    *,
    repo: str = DEFAULT_REPO,
    token: str,
    dispatch_token: str | None = None,
    dry_run: bool = False,
    max_dispatches: int = 25,
    max_retries: int = 3,
    current_verifier_ref: str | None = None,
    live_incumbents: Mapping[tuple[str, int, str | None], int] | None = None,
    pr_metadata_fn: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
    use_screen_workflow_runs: bool = False,
    http_fn: Callable[..., tuple[int, Any]] = _http_json,
) -> dict[str, Any]:
    if not _REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repo slug: {repo!r}")
    if max_dispatches < 0 or max_retries < 1:
        raise ValueError("Invalid max_dispatches/max_retries bounds.")
    if current_verifier_ref is not None and not _SHA40_RE.fullmatch(current_verifier_ref.lower()):
        raise ValueError(f"Invalid current_verifier_ref: {current_verifier_ref!r}")
    verifier_ref = current_verifier_ref.lower() if current_verifier_ref else None

    # Use the 5,000 req/hr App token for pulls/files/comments/runs/dispatches; keep GITHUB_TOKEN
    # strictly as a fallback for `/commits/{sha}/check-runs` (live App lacks checks:read).
    api_token = dispatch_token or token

    open_prs: list[Any] = []
    for page in range(1, 6):
        _, page_prs = http_fn(
            "GET",
            f"https://api.github.com/repos/{repo}/pulls?state=open&base=main&per_page=100&page={page}",
            api_token,
        )
        if not isinstance(page_prs, list):
            if page == 1:
                raise RuntimeError("Unexpected GitHub pulls response.")
            break
        open_prs.extend(page_prs)
        if len(page_prs) < 100:
            break

    workflow_runs: list[Any] = []
    for page in range(1, 3):
        _, wf_resp = http_fn(
            "GET",
            f"https://api.github.com/repos/{repo}/actions/workflows/{VERIFY_WORKFLOW_FILE}/runs?per_page=100&page={page}",
            api_token,
        )
        page_runs = wf_resp.get("workflow_runs", []) if isinstance(wf_resp, Mapping) else []
        if not isinstance(page_runs, list):
            break
        workflow_runs.extend(page_runs)
        if len(page_runs) < 100:
            break

    screen_workflow_runs: list[Any] = []
    if use_screen_workflow_runs:
        for page in range(1, 6):
            _, sr_resp = http_fn(
                "GET",
                f"https://api.github.com/repos/{repo}/actions/workflows/{SCREEN_WORKFLOW_FILE}/runs?per_page=100&page={page}",
                api_token,
            )
            page_sr = sr_resp.get("workflow_runs", []) if isinstance(sr_resp, Mapping) else []
            if not isinstance(page_sr, list):
                break
            screen_workflow_runs.extend(page_sr)
            if len(page_sr) < 100:
                break

    check_runs_cache: dict[str, bool] = {}

    decisions: list[dict[str, Any]] = []
    dispatched: list[int] = []
    warnings: list[str] = []
    eligible_candidates: list[dict[str, Any]] = []
    seen_candidates: dict[tuple[str, int, str | None, str], int] = {}
    seen_heads: dict[str, int] = {}

    # Deterministic PR ordering: earliest PR number wins duplicate tie-breaking.
    sorted_prs = sorted(
        (pr for pr in open_prs if isinstance(pr, Mapping)),
        key=lambda p: (int(p["number"]) if isinstance(p.get("number"), int) and not isinstance(p.get("number"), bool) else 10**9),
    )

    for pr in sorted_prs:
        pr_number = pr.get("number")
        if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number < 1:
            continue
        head_sha = str((pr.get("head") or {}).get("sha") or "").strip().lower()
        base_ref = str((pr.get("base") or {}).get("ref") or "")
        if pr.get("draft") is True:
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": "draft"})
            continue
        if base_ref != "main":
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": "base_not_main"})
            continue
        if not _SHA40_RE.fullmatch(head_sha):
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": "invalid_head_sha"})
            continue

        _, pr_files = http_fn(
            "GET",
            f"https://api.github.com/repos/{repo}/pulls/{pr_number}/files?per_page=100",
            api_token,
        )
        if not isinstance(pr_files, list):
            pr_files = []
        sub_only, path_reason = _is_submissions_only_files(pr_files)
        if not sub_only:
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": path_reason})
            continue
        # If GitHub truncated changed files at 100, skip safely instead of assuming data-only.
        if len(pr_files) >= 100:
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "resource_limit", "reason": "too_many_changed_files"})
            continue

        # Evaluate zero-GITHUB_TOKEN checks FIRST (already-fetched verify runs & App-token comments)
        # so active, exhausted, or already-rejected PRs never burn /check-runs quota.
        matched_runs = _matching_verify_runs(workflow_runs, pr_number=pr_number, head_sha=head_sha)
        if _verify_run_active(matched_runs):
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "resource_limit", "reason": "already_running"})
            continue

        # Count only attempts matching this exact head_sha (via commit head_sha or run-name display_title).
        head_attempts = [
            r for r in matched_runs
            if str(r.get("head_sha") or "").lower() == head_sha
            or head_sha in str(r.get("display_title") or "").lower()
        ]
        if len(head_attempts) >= max_retries:
            msg = f"PR #{pr_number} ({head_sha[:12]}) reached max retries ({len(head_attempts)}/{max_retries}); operator review needed."
            warnings.append(msg)
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "resource_limit", "reason": "max_retries_reached", "attempts": len(head_attempts)})
            continue

        _, comments = http_fn(
            "GET",
            f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments?per_page=100",
            api_token,
        )
        if not isinstance(comments, list):
            comments = []
        if _already_rejected_for_head(comments, head_sha, current_verifier_ref=verifier_ref):
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": "already_rejected_for_head"})
            continue

        screen_ok: bool | None = (
            _screen_passed_from_workflow_runs(screen_workflow_runs, head_sha)
            if use_screen_workflow_runs
            else None
        )
        if screen_ok is None:
            if head_sha in check_runs_cache:
                screen_ok = check_runs_cache[head_sha]
            else:
                _, checks_resp = http_fn(
                    "GET",
                    f"https://api.github.com/repos/{repo}/commits/{head_sha}/check-runs?per_page=100",
                    token,
                )
                check_runs = checks_resp.get("check_runs", []) if isinstance(checks_resp, Mapping) else []
                screen_ok = _screen_check_passed(check_runs)
                check_runs_cache[head_sha] = screen_ok
        if not screen_ok:
            decisions.append({"pr_number": pr_number, "head_sha": head_sha, "action": "skip", "classification": "invalid", "reason": "screen_check_not_success"})
            continue

        meta = pr_metadata_fn(pr) if pr_metadata_fn is not None else None
        cls_override, reason_override, extra = _classify_and_prioritize_decision(
            pr_number=pr_number,
            head_sha=head_sha,
            meta=meta,
            live_incumbents=live_incumbents,
            seen_candidates=seen_candidates,
            seen_heads=seen_heads,
        )
        if cls_override is not None:
            decisions.append({
                "pr_number": pr_number,
                "head_sha": head_sha,
                "action": "skip",
                "classification": cls_override,
                "reason": reason_override,
                **extra,
            })
            continue

        eligible_candidates.append({
            "pr_number": pr_number,
            "head_sha": head_sha,
            "prior_attempts": len(head_attempts),
        })

    # Prioritize eligible non-superseded, non-duplicate PRs deterministically (fewest attempts, then earliest PR).
    eligible_candidates.sort(key=lambda item: (int(item["prior_attempts"]), int(item["pr_number"])))
    eligible_remaining = 0
    for cand in eligible_candidates:
        pr_number = int(cand["pr_number"])
        head_sha = str(cand["head_sha"])
        prior_attempts = int(cand["prior_attempts"])
        if len(dispatched) >= max_dispatches:
            eligible_remaining += 1
            decisions.append({
                "pr_number": pr_number,
                "head_sha": head_sha,
                "action": "skip",
                "classification": "resource_limit",
                "reason": "max_dispatches_reached",
                "prior_attempts": prior_attempts,
            })
            continue

        if dry_run:
            dispatched.append(pr_number)
            decisions.append({
                "pr_number": pr_number,
                "head_sha": head_sha,
                "action": "would_dispatch",
                "classification": "eligible_stalled",
                "prior_attempts": prior_attempts,
            })
            continue

        dispatch_inputs: dict[str, str] = {
            "pr_number": str(pr_number),
            "expected_head_sha": head_sha,
        }
        if verifier_ref:
            dispatch_inputs["verifier_ref"] = verifier_ref
        status, _ = http_fn(
            "POST",
            f"https://api.github.com/repos/{repo}/actions/workflows/{VERIFY_WORKFLOW_FILE}/dispatches",
            dispatch_token or token,
            payload={
                "ref": "main",
                "inputs": dispatch_inputs,
            },
        )
        if not (200 <= int(status) < 300):
            raise RuntimeError(f"Failed to dispatch {VERIFY_WORKFLOW_FILE} for PR #{pr_number}: HTTP {status}")
        dispatched.append(pr_number)
        decisions.append({
            "pr_number": pr_number,
            "head_sha": head_sha,
            "action": "dispatched",
            "classification": "eligible_stalled",
            "prior_attempts": prior_attempts,
            "http_status": int(status),
        })

    decisions.sort(key=lambda d: int(d["pr_number"]))
    by_classification: dict[str, int] = {
        "eligible_stalled": 0,
        "superseded_by_live_incumbent": 0,
        "duplicate_of_earlier_pr": 0,
        "resource_limit": 0,
        "invalid": 0,
    }
    for d in decisions:
        ckey = str(d.get("classification") or "invalid")
        by_classification[ckey] = by_classification.get(ckey, 0) + 1

    return {
        "repo": repo,
        "dry_run": dry_run,
        "open_pr_count": len(open_prs),
        "dispatched": dispatched,
        "dispatched_count": len(dispatched),
        "queue_summary": {
            "total_open": len(open_prs),
            "by_classification": by_classification,
            "dispatched_count": len(dispatched),
            "eligible_remaining_count": eligible_remaining,
        },
        "warnings": warnings,
        "decisions": decisions,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sweep stalled submission PRs and dispatch verify-and-publish.yml.")
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--max-dispatches", type=int, default=25)
    parser.add_argument("--max-retries", type=int, default=3)
    parser.add_argument("--verifier-ref", default=None)
    parser.add_argument(
        "--use-screen-runs",
        action="store_true",
        help="Check screen-submission.yml runs via App token before falling back to /commits/{sha}/check-runs.",
    )
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN", "").strip()
    dispatch_token = os.environ.get("GH_DISPATCH_TOKEN", "").strip() or token
    if not token:
        token = dispatch_token
    if not token:
        raise SystemExit("ERROR: GH_TOKEN or GH_DISPATCH_TOKEN is required.")
    verifier_ref = (args.verifier_ref or "").strip().lower() or _detect_pinned_verifier_ref()
    use_screen_runs = bool(args.use_screen_runs or dispatch_token != token)

    try:
        summary = sweep_open_prs(
            repo=args.repo,
            token=token,
            dispatch_token=dispatch_token,
            dry_run=args.dry_run,
            max_dispatches=args.max_dispatches,
            max_retries=args.max_retries,
            current_verifier_ref=verifier_ref,
            use_screen_workflow_runs=use_screen_runs,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": _redact(str(exc), (token, dispatch_token))}, indent=2, sort_keys=True))
        return 1

    print(json.dumps({"ok": True, **summary}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
