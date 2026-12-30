#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Durable, recoverable publication queue for verified Race to Zero submissions.

Architecture (resolves open-algorithm-agents#1314 and race-to-zero-engine#2):
- Job 1 (`verify-submission`): parallel, zero secrets, isolated Lean 4.14.0 replay
  + Sigstore attestation of `verification-result.json`.
- Job 2 (`publish-verified-result`): parallel per-PR concurrency (NO global
  `publish-merge-gate-main` eviction!). Verifies Sigstore attestation, signs the
  hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 receipt, and durably enqueues a signed
  `rtz-publish-queue-ticket-v1` onto the orphan branch `publish-queue-state`.
- Serial single-consumer drainer (`publish-queue-drain.yml`): processes pending
  tickets sequentially in fair round-robin order across contributors (lowest cost
  first within each `(race_id, spec_version, case_id)`). Treats
  `publish-queue-state` as untrusted storage: cryptographically re-verifies every
  ticket signature against `verifier/transparency/keyring.json` and revalidates
  live PR head, base branch, data-only changed files, contract, live incumbent,
  and duplicate `canonical_sbean_sha256` immediately before merging.
- Never uses `--admin` bypasses and never touches `main` for queue state.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import pr_publish_gate as gate
import run_pr_verification as rpv

TICKET_SCHEMA_VERSION = "rtz-publish-queue-ticket-v1"
PROCESSED_SCHEMA_VERSION = "rtz-publish-queue-processed-v1"
DEFAULT_QUEUE_BRANCH = "publish-queue-state"
DEFAULT_REPO = "race-to-zero/open-algorithm-agents"
DRAIN_WORKFLOW_FILE = "publish-queue-drain.yml"

TERMINAL_STATES: frozenset[str] = frozenset({
    "PUBLISHED",
    "PUBLISHED_PENDING_DATA_RECONCILE",
    "SUPERSEDED",
    "DUPLICATE",
    "INVALID",
    "STALE_HEAD",
    "CLOSED",
})

_BRANCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PENDING_DIR = "queue/pending"
_PROCESSED_DIR = "queue/processed"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_branch(branch: str) -> str:
    b = branch.strip()
    if b == "main" or b == "master" or not _BRANCH_RE.fullmatch(b):
        raise ValueError(f"Invalid queue branch {branch!r} (must be lowercase non-main branch).")
    return b


def pending_rel_path(pr_number: int) -> str:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    return f"{_PENDING_DIR}/pr-{pr_number}.json"


def processed_rel_path(pr_number: int, head_sha: str) -> str:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    h = str(head_sha or "").strip().lower()
    if not _SHA40_RE.fullmatch(h):
        raise ValueError(f"Invalid head_sha: {head_sha!r}")
    return f"{_PROCESSED_DIR}/pr-{pr_number}-{h[:8]}.json"


def build_ticket(
    *,
    pr_number: int,
    pr_head_sha: str,
    verification_result: Mapping[str, Any],
    signed_receipt: Mapping[str, Any],
    owner_id: int | None = None,
    owner_handle: str = "unknown",
    enqueued_at: str | None = None,
) -> dict[str, Any]:
    """Construct a schema-valid `rtz-publish-queue-ticket-v1` object."""
    head = str(pr_head_sha or "").strip().lower()
    if not _SHA40_RE.fullmatch(head):
        raise ValueError(f"Invalid pr_head_sha: {pr_head_sha!r}")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    race_id = str(verification_result.get("race_id") or "").strip()
    spec_ver = verification_result.get("spec_version")
    cost = verification_result.get("cost")
    sub_id = str(verification_result.get("submission_id") or "").strip()
    canon_sha = str(verification_result.get("canonical_sbean_sha256") or "").strip().lower()
    case_raw = verification_result.get("case_id")
    case_id = str(case_raw).strip() if isinstance(case_raw, str) and case_raw.strip() else None
    if not race_id or isinstance(spec_ver, bool) or not isinstance(spec_ver, int) or spec_ver < 1:
        raise ValueError("verification_result missing valid race_id/spec_version.")
    if isinstance(cost, bool) or not isinstance(cost, int) or cost < 0:
        raise ValueError("verification_result missing valid non-negative integer cost.")
    if not sub_id:
        raise ValueError("verification_result missing submission_id.")
    if not _SHA64_RE.fullmatch(canon_sha):
        raise ValueError("verification_result missing valid 64-hex canonical_sbean_sha256.")

    clean_owner_id = (
        int(owner_id) if isinstance(owner_id, int) and not isinstance(owner_id, bool) and owner_id > 0 else None
    )
    clean_handle = re.sub(r"[^A-Za-z0-9_.-]", "", str(owner_handle or "unknown"))[:64] or "unknown"

    return {
        "schema_version": TICKET_SCHEMA_VERSION,
        "pr_number": pr_number,
        "pr_head_sha": head,
        "submission_id": sub_id,
        "race_id": race_id,
        "spec_version": spec_ver,
        "case_id": case_id,
        "cost": cost,
        "canonical_sbean_sha256": canon_sha,
        "owner_id": clean_owner_id,
        "owner_handle": clean_handle,
        "enqueued_at": enqueued_at or _utc_now_iso(),
        "infra_attempts": 0,
        "last_infra_error": None,
        "verification_result": dict(verification_result),
        "signed_receipt": dict(signed_receipt),
    }


def validate_ticket_schema(ticket: Any) -> tuple[bool, str | None]:
    """Strictly validate ticket structure before cryptographic/live revalidation."""
    if not isinstance(ticket, Mapping):
        return False, "ticket_not_object"
    if ticket.get("schema_version") != TICKET_SCHEMA_VERSION:
        return False, "ticket_schema_version_mismatch"
    pr_num = ticket.get("pr_number")
    if isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num < 1:
        return False, "ticket_invalid_pr_number"
    head = str(ticket.get("pr_head_sha") or "").lower()
    if not _SHA40_RE.fullmatch(head):
        return False, "ticket_invalid_pr_head_sha"
    spec_ver = ticket.get("spec_version")
    if isinstance(spec_ver, bool) or not isinstance(spec_ver, int) or spec_ver < 1:
        return False, "ticket_invalid_spec_version"
    cost = ticket.get("cost")
    if isinstance(cost, bool) or not isinstance(cost, int) or cost < 0:
        return False, "ticket_invalid_cost"
    canon_sha = str(ticket.get("canonical_sbean_sha256") or "").lower()
    if not _SHA64_RE.fullmatch(canon_sha):
        return False, "ticket_invalid_canonical_sbean_sha256"
    if not isinstance(ticket.get("submission_id"), str) or not ticket["submission_id"].strip():
        return False, "ticket_missing_submission_id"
    if not isinstance(ticket.get("race_id"), str) or not ticket["race_id"].strip():
        return False, "ticket_missing_race_id"
    res = ticket.get("verification_result")
    signed = ticket.get("signed_receipt")
    if not isinstance(res, Mapping) or not isinstance(signed, Mapping):
        return False, "ticket_missing_result_or_receipt"
    if str(res.get("pr_head_sha") or "").lower() != head:
        return False, "ticket_result_head_mismatch"
    if str(res.get("race_id") or "") != ticket.get("race_id"):
        return False, "ticket_result_race_mismatch"
    if res.get("spec_version") != spec_ver:
        return False, "ticket_result_spec_version_mismatch"
    if res.get("cost") != cost:
        return False, "ticket_result_cost_mismatch"
    if str(res.get("canonical_sbean_sha256") or "").lower() != canon_sha:
        return False, "ticket_result_sbean_sha_mismatch"
    attempts = ticket.get("infra_attempts", 0)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 0:
        return False, "ticket_invalid_infra_attempts"
    return True, None


def verify_ticket_receipt(
    ticket: Mapping[str, Any],
    *,
    verifier_root: Path,
    keyring_path: Path | None = None,
) -> tuple[bool, str | None]:
    """Treat queue branch as untrusted storage: independently verify hybrid PQ signature."""
    s_ok, s_err = validate_ticket_schema(ticket)
    if not s_ok:
        return False, s_err
    return gate.verify_signed_receipt_binding(
        signed=ticket["signed_receipt"],
        res=ticket["verification_result"],
        pr_number=int(ticket["pr_number"]),
        expected_head=str(ticket["pr_head_sha"]),
        verifier_root=verifier_root,
        keyring_path=keyring_path,
    )


def _owner_bucket_key(ticket: Mapping[str, Any]) -> str:
    oid = ticket.get("owner_id")
    if isinstance(oid, int) and not isinstance(oid, bool) and oid > 0:
        return f"id:{oid}"
    handle = str(ticket.get("owner_handle") or "unknown").strip().lower()
    return f"handle:{handle}"


def order_pending_tickets(tickets: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Order tickets fairly: round-robin across contributors, lowest cost first per case.

    Algorithm:
    1. Group by `(race_id, spec_version, case_id)` and sort each case group by
       `(cost, enqueued_at, pr_number)` so the best candidate for a contested case
       is always evaluated before higher-cost competing tickets.
    2. For each contributor bucket (`owner_id` or fallback `owner_handle`), sort
       their tickets by `(case_best_rank, cost, enqueued_at, pr_number)` where
       `case_best_rank == 0` for the lowest-cost ticket in a case group.
    3. Interleave contributor buckets round-robin (non-founder contributors ahead
       of founder when starting a round so bursts never starve external contributors).
    """
    case_groups: dict[tuple[str, int, str | None], list[dict[str, Any]]] = {}
    for raw in tickets:
        t = dict(raw)
        cid_raw = t.get("case_id")
        cid = str(cid_raw).strip() if isinstance(cid_raw, str) and cid_raw.strip() else None
        ckey = (str(t.get("race_id") or ""), int(t.get("spec_version") or 0), cid)
        case_groups.setdefault(ckey, []).append(t)

    # Track per-case rank so the lowest-cost candidate on any contested case always wins
    # its group before higher-cost submissions (even across different contributors).
    ranked: list[tuple[int, dict[str, Any]]] = []
    for rows in case_groups.values():
        rows.sort(
            key=lambda x: (
                int(x.get("cost") if isinstance(x.get("cost"), int) else 10**18),
                str(x.get("enqueued_at") or ""),
                int(x.get("pr_number") or 0),
            )
        )
        for rank_idx, row in enumerate(rows):
            ranked.append((rank_idx, row))

    # First interleave all rank-0 (lowest-cost per case) tickets round-robin across contributors,
    # then rank-1+, so contested cases pick the true minimum while unrelated cases stay fair!
    by_rank: dict[int, dict[str, list[dict[str, Any]]]] = {}
    for rank_idx, row in ranked:
        bkey = _owner_bucket_key(row)
        by_rank.setdefault(rank_idx, {}).setdefault(bkey, []).append(row)

    ordered: list[dict[str, Any]] = []
    for rank_idx in sorted(by_rank.keys()):
        buckets = by_rank[rank_idx]
        for rows in buckets.values():
            rows.sort(
                key=lambda x: (
                    str(x.get("enqueued_at") or ""),
                    int(x.get("cost") if isinstance(x.get("cost"), int) else 10**18),
                    int(x.get("pr_number") or 0),
                )
            )
        # Deterministic rotation: external contributors ahead of founder handle.
        def _bucket_sort_key(bk: str) -> tuple[int, str]:
            sample = buckets[bk][0]
            h = str(sample.get("owner_handle") or "").strip().lower()
            is_founder = 1 if (sample.get("owner_id") == 39216971 or h == "chokyotager") else 0
            return (is_founder, bk)

        order_keys = sorted(buckets.keys(), key=_bucket_sort_key)
        idx = 0
        while True:
            added = False
            for bk in order_keys:
                if idx < len(buckets[bk]):
                    ordered.append(buckets[bk][idx])
                    added = True
            if not added:
                break
            idx += 1
    return ordered


def _load_ledger_state(
    ledger_path: Path,
) -> tuple[dict[tuple[str, int, str | None], int], dict[tuple[str, int, str | None], set[str]], set[int], set[str]]:
    """Parse active incumbents, canonical hashes, PR numbers, and revoked entry IDs from ledger."""
    incumbents: dict[tuple[str, int, str | None], int] = {}
    canon_hashes: dict[tuple[str, int, str | None], set[str]] = {}
    pr_numbers: set[int] = set()
    revoked: set[str] = set()
    if not ledger_path.is_file() or ledger_path.stat().st_size == 0:
        return incumbents, canon_hashes, pr_numbers, revoked

    events: list[dict[str, Any]] = []
    for lineno, raw_line in enumerate(ledger_path.read_bytes().splitlines(), start=1):
        if not raw_line.strip():
            continue
        ev = rpv.parse_strict_json_bytes(raw_line, label=f"{ledger_path.name}:{lineno}")
        if isinstance(ev, dict):
            events.append(ev)
            if ev.get("type") in ("entry_withdrawn", "entry_suspended", "entry_reversed", "entry_rejected"):
                eid = ev.get("entry_id") or ev.get("target_entry_id")
                if isinstance(eid, str) and eid:
                    revoked.add(eid)

    for ev in events:
        if ev.get("type") != "plan_evaluated":
            continue
        eid = ev.get("entry_id")
        if isinstance(eid, str) and eid in revoked:
            continue
        pr_num = ev.get("pr_number")
        if isinstance(pr_num, int) and not isinstance(pr_num, bool):
            pr_numbers.add(pr_num)
        rid = str(ev.get("race_id") or "").strip()
        sver = ev.get("spec_version")
        if not rid or isinstance(sver, bool) or not isinstance(sver, int):
            continue
        cid_raw = ev.get("case_id")
        cid = str(cid_raw).strip() if isinstance(cid_raw, str) and cid_raw.strip() else None
        key = (rid, sver, cid)
        cost = ev.get("work_cost")
        if isinstance(cost, int) and not isinstance(cost, bool):
            prev = incumbents.get(key)
            if prev is None or cost < prev:
                incumbents[key] = cost
        csha = str(ev.get("canonical_sbean_sha256") or "").strip().lower()
        if _SHA64_RE.fullmatch(csha):
            canon_hashes.setdefault(key, set()).add(csha)

    return incumbents, canon_hashes, pr_numbers, revoked


def _make_processed_record(
    ticket: Mapping[str, Any],
    *,
    terminal_state: str,
    reason: str,
    merge_commit_sha: str | None = None,
    dispatch_http_status: int | None = None,
) -> dict[str, Any]:
    if terminal_state not in TERMINAL_STATES:
        raise ValueError(f"Unsupported terminal_state: {terminal_state!r}")
    return {
        "schema_version": PROCESSED_SCHEMA_VERSION,
        "pr_number": int(ticket["pr_number"]),
        "pr_head_sha": str(ticket["pr_head_sha"]).lower(),
        "submission_id": str(ticket.get("submission_id") or ""),
        "race_id": str(ticket.get("race_id") or ""),
        "spec_version": int(ticket.get("spec_version") or 0),
        "case_id": ticket.get("case_id"),
        "cost": int(ticket.get("cost") or 0),
        "canonical_sbean_sha256": str(ticket.get("canonical_sbean_sha256") or "").lower(),
        "owner_id": ticket.get("owner_id"),
        "owner_handle": str(ticket.get("owner_handle") or "unknown"),
        "terminal_state": terminal_state,
        "processed_at": _utc_now_iso(),
        "reason": str(reason or "")[:300],
        "merge_commit_sha": merge_commit_sha,
        "dispatch_http_status": dispatch_http_status,
    }


def _git_env_with_token(token: str) -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    if token:
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"url.https://x-access-token:{token}@github.com/.insteadOf"
        env["GIT_CONFIG_VALUE_0"] = "https://github.com/"
    return env


def _git(args: Sequence[str], *, cwd: Path, env: Mapping[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=dict(env),
        check=check,
        capture_output=True,
        text=True,
    )


def _sync_branch_apply_and_push(
    *,
    repo: str,
    branch: str,
    token: str,
    commit_message: str,
    mutate_fn: Callable[[Path], tuple[bool, Any]],
    max_attempts: int = 8,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    """Apply `mutate_fn(workdir)` atomically onto orphan `branch` with bounded CAS push retries."""
    if not _REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repo slug: {repo!r}")
    safe_b = _safe_branch(branch)
    remote_url = f"https://github.com/{repo}.git"
    env = _git_env_with_token(token)

    last_err = ""
    for attempt in range(1, max(1, max_attempts) + 1):
        with tempfile.TemporaryDirectory(prefix="rtz_pqueue_") as tmp:
            work = Path(tmp)
            _git(["init", "-b", safe_b], cwd=work, env=env)
            _git(["config", "user.name", "github-actions[bot]"], cwd=work, env=env)
            _git(["config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=work, env=env)
            ls = _git(["ls-remote", "--exit-code", "--heads", remote_url, safe_b], cwd=work, env=env, check=False)
            remote_exists = ls.returncode == 0
            old_sha = ""
            if remote_exists:
                _git(["fetch", "--depth=1", remote_url, f"refs/heads/{safe_b}"], cwd=work, env=env)
                _git(["checkout", "-B", safe_b, "FETCH_HEAD"], cwd=work, env=env)
                old_sha = _git(["rev-parse", "HEAD"], cwd=work, env=env).stdout.strip()

            changed, result = mutate_fn(work)
            if not changed:
                return result

            _git(["add", "-A", "--", "queue"], cwd=work, env=env)
            diff = _git(["diff", "--cached", "--quiet"], cwd=work, env=env, check=False)
            if diff.returncode == 0:
                return result
            _git(["commit", "-m", commit_message], cwd=work, env=env)

            push_args = ["push"]
            if remote_exists and _SHA40_RE.fullmatch(old_sha):
                push_args.append(f"--force-with-lease=refs/heads/{safe_b}:{old_sha}")
            push_args.extend([remote_url, f"HEAD:refs/heads/{safe_b}"])
            push_res = _git(push_args, cwd=work, env=env, check=False)
            if push_res.returncode == 0:
                return result
            last_err = (push_res.stderr or push_res.stdout or "push rejected").strip()[:300]
            if attempt < max_attempts:
                delay = min(10.0, (0.5 * (2 ** (attempt - 1))) + random.uniform(0.05, 0.35))
                sleep_fn(delay)
    raise RuntimeError(f"Failed to push queue update to {safe_b} after {max_attempts} attempts: {last_err}")


def enqueue_ticket_dir(queue_dir: Path, ticket: Mapping[str, Any]) -> tuple[bool, str]:
    """Write `queue/pending/pr-<N>.json` idempotently inside `queue_dir`."""
    ok, err = validate_ticket_schema(ticket)
    if not ok:
        raise ValueError(f"Refusing to enqueue invalid ticket: {err}")
    pr_num = int(ticket["pr_number"])
    head = str(ticket["pr_head_sha"]).lower()

    # Skip if this exact (pr_number, head_sha) already reached a terminal state.
    proc_path = queue_dir / processed_rel_path(pr_num, head)
    if proc_path.is_file():
        return False, "already_processed"

    pend_path = queue_dir / pending_rel_path(pr_num)
    if pend_path.is_file():
        try:
            existing = json.loads(pend_path.read_text(encoding="utf-8"))
            if (
                isinstance(existing, Mapping)
                and str(existing.get("pr_head_sha") or "").lower() == head
            ):
                return False, "already_pending"
        except json.JSONDecodeError:
            pass

    pend_path.parent.mkdir(parents=True, exist_ok=True)
    pend_path.write_text(json.dumps(dict(ticket), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return True, "enqueued"


def load_queue_dir(queue_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load all pending tickets and processed records from `queue_dir`."""
    pending: list[dict[str, Any]] = []
    pend_dir = queue_dir / _PENDING_DIR
    if pend_dir.is_dir():
        for p in sorted(pend_dir.glob("pr-*.json")):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                obj = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                obj = {"_corrupt_path": str(p.relative_to(queue_dir)), "pr_number": _parse_pr_from_name(p.name)}
            if isinstance(obj, dict):
                pending.append(obj)

    processed: list[dict[str, Any]] = []
    proc_dir = queue_dir / _PROCESSED_DIR
    if proc_dir.is_dir():
        for p in sorted(proc_dir.glob("pr-*.json")):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                obj = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                processed.append(obj)
    return pending, processed


def _parse_pr_from_name(name: str) -> int:
    m = re.match(r"pr-(\d+)", name)
    return int(m.group(1)) if m else 0


def _apply_ticket_transition_dir(
    queue_dir: Path,
    *,
    pr_number: int,
    expected_head_sha: str,
    processed_record: Mapping[str, Any] | None = None,
    updated_pending_ticket: Mapping[str, Any] | None = None,
) -> bool:
    """Safely transition `queue/pending/pr-<N>.json` without clobbering newer concurrent pushes."""
    pend_path = queue_dir / pending_rel_path(pr_number)
    changed = False
    head_low = expected_head_sha.strip().lower()
    if pend_path.is_file():
        try:
            current = json.loads(pend_path.read_text(encoding="utf-8"))
            cur_head = str(current.get("pr_head_sha") or "").lower() if isinstance(current, Mapping) else ""
        except json.JSONDecodeError:
            cur_head = head_low
        if cur_head and head_low and cur_head != head_low:
            # A newer head commit was enqueued concurrently while draining the old head; leave it!
            if processed_record is not None:
                proc_path = queue_dir / processed_rel_path(pr_number, head_low)
                proc_path.parent.mkdir(parents=True, exist_ok=True)
                proc_path.write_text(json.dumps(dict(processed_record), indent=2, sort_keys=True) + "\n", encoding="utf-8")
                return True
            return False
        if updated_pending_ticket is not None:
            pend_path.write_text(json.dumps(dict(updated_pending_ticket), indent=2, sort_keys=True) + "\n", encoding="utf-8")
            changed = True
        elif processed_record is not None:
            pend_path.unlink()
            changed = True
    if processed_record is not None and _SHA40_RE.fullmatch(head_low):
        proc_path = queue_dir / processed_rel_path(pr_number, head_low)
        proc_path.parent.mkdir(parents=True, exist_ok=True)
        proc_path.write_text(json.dumps(dict(processed_record), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        changed = True
    return changed


def _is_transient_infra_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "http 403",
            "http 405",
            "http 409",
            "http 429",
            "http 500",
            "http 502",
            "http 503",
            "http 504",
            "timed out",
            "rate limit",
            "still computing",
            "base branch was modified",
            "try again",
            "not mergeable",
            "temporary",
        )
    )


def _seed_in_batch_state(
    ledger_path: Path,
    processed: Sequence[Mapping[str, Any]],
) -> tuple[dict[tuple[str, int, str | None], int], dict[tuple[str, int, str | None], set[str]], set[int]]:
    incumbents, canon_hashes, pr_numbers, _revoked = _load_ledger_state(ledger_path)
    for rec in processed:
        tstate = str(rec.get("terminal_state") or "")
        if tstate not in {"PUBLISHED", "PUBLISHED_PENDING_DATA_RECONCILE"}:
            continue
        pr_num = rec.get("pr_number")
        if isinstance(pr_num, int) and not isinstance(pr_num, bool):
            pr_numbers.add(pr_num)
        rid = str(rec.get("race_id") or "").strip()
        sver = rec.get("spec_version")
        if not rid or isinstance(sver, bool) or not isinstance(sver, int):
            continue
        cid_raw = rec.get("case_id")
        cid = str(cid_raw).strip() if isinstance(cid_raw, str) and cid_raw.strip() else None
        key = (rid, sver, cid)
        cost = rec.get("cost")
        if isinstance(cost, int) and not isinstance(cost, bool):
            prev = incumbents.get(key)
            if prev is None or cost < prev:
                incumbents[key] = cost
        csha = str(rec.get("canonical_sbean_sha256") or "").strip().lower()
        if _SHA64_RE.fullmatch(csha):
            canon_hashes.setdefault(key, set()).add(csha)
    return incumbents, canon_hashes, pr_numbers


def _process_single_ticket(
    *,
    ticket: Mapping[str, Any],
    repo: str,
    verifier_root: Path,
    keyring_path: Path | None,
    reviewer_token: str,
    dispatch_token: str,
    in_batch_incumbents: dict[tuple[str, int, str | None], int],
    in_batch_hashes: dict[tuple[str, int, str | None], set[str]],
    published_pr_numbers: set[int],
    http_fn: Callable[..., tuple[int, Any]],
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
    verify_receipt_fn: Callable[..., tuple[bool, str | None]],
    check_live_incumbent: bool = True,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    """Process one ticket. Returns (action, processed_record_or_None, updated_pending_or_None)."""
    if "_corrupt_path" in ticket:
        return "INVALID", None, None

    s_ok, s_err = validate_ticket_schema(ticket)
    if not s_ok:
        rec = _make_processed_record(
            {
                "pr_number": ticket.get("pr_number") or 0,
                "pr_head_sha": ticket.get("pr_head_sha") or ("0" * 40),
                "submission_id": ticket.get("submission_id") or "",
                "race_id": ticket.get("race_id") or "",
                "spec_version": ticket.get("spec_version") or 0,
                "case_id": ticket.get("case_id"),
                "cost": ticket.get("cost") or 0,
                "canonical_sbean_sha256": ticket.get("canonical_sbean_sha256") or ("0" * 64),
                "owner_id": ticket.get("owner_id"),
                "owner_handle": ticket.get("owner_handle") or "unknown",
            },
            terminal_state="INVALID",
            reason=f"schema_invalid:{s_err}",
        )
        return "INVALID", rec, None

    pr_num = int(ticket["pr_number"])
    head_sha = str(ticket["pr_head_sha"]).lower()
    res = ticket["verification_result"]
    signed = ticket["signed_receipt"]
    rid = str(ticket["race_id"])
    sver = int(ticket["spec_version"])
    cid_raw = ticket.get("case_id")
    cid = str(cid_raw).strip() if isinstance(cid_raw, str) and cid_raw.strip() else None
    case_key = (rid, sver, cid)
    cost = int(ticket["cost"])
    canon_sha = str(ticket["canonical_sbean_sha256"]).lower()

    def _post_pr_comment(body: str) -> None:
        if not reviewer_token.strip():
            return
        env = {**os.environ, "GH_TOKEN": reviewer_token.strip()}
        run_cmd(
            ["gh", "pr", "comment", str(pr_num), "--repo", repo, "--body", body],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )

    def _defer_infra(reason: str) -> tuple[str, None, dict[str, Any]]:
        updated = dict(ticket)
        updated["infra_attempts"] = int(ticket.get("infra_attempts") or 0) + 1
        updated["last_infra_error"] = str(reason)[:240]
        return "RETRY_INFRA", None, updated

    # 1. Independently verify cryptographic PQ receipt (queue branch is untrusted!).
    sig_ok, sig_err = verify_receipt_fn(ticket, verifier_root=verifier_root, keyring_path=keyring_path)
    if not sig_ok:
        return "INVALID", _make_processed_record(ticket, terminal_state="INVALID", reason=f"receipt_invalid:{sig_err}"), None

    # 2. Fetch live PR state & changed files.
    try:
        _, live_pr = http_fn("GET", f"https://api.github.com/repos/{repo}/pulls/{pr_num}", reviewer_token)
        if not isinstance(live_pr, Mapping):
            return _defer_infra("unexpected_live_pr_response")
        live_state = str(live_pr.get("state") or "").lower()
        live_merged = live_pr.get("merged") is True
        live_head = str((live_pr.get("head") or {}).get("sha") or "").lower()
        live_merge_sha = str(live_pr.get("merge_commit_sha") or "").lower()

        if live_merged and _SHA40_RE.fullmatch(live_merge_sha):
            tstate = "PUBLISHED" if pr_num in published_pr_numbers else "PUBLISHED_PENDING_DATA_RECONCILE"
            prev = in_batch_incumbents.get(case_key)
            if prev is None or cost < prev:
                in_batch_incumbents[case_key] = cost
            in_batch_hashes.setdefault(case_key, set()).add(canon_sha)
            published_pr_numbers.add(pr_num)
            return tstate, _make_processed_record(ticket, terminal_state=tstate, reason="already_merged", merge_commit_sha=live_merge_sha), None
        if live_state != "open":
            return "CLOSED", _make_processed_record(ticket, terminal_state="CLOSED", reason=f"pr_closed_state:{live_state}"), None
        if live_head != head_sha:
            try:
                _post_pr_comment(
                    f"### Race to Zero Publication Queue Notice\n"
                    f"- Queued commit `{head_sha[:12]}` was superseded by new PR head `{live_head[:12]}` before merge.\n"
                    f"- The newer head commit will be screened and verified independently."
                )
            except Exception:
                pass
            return "STALE_HEAD", _make_processed_record(ticket, terminal_state="STALE_HEAD", reason=f"head_moved:{live_head[:12]}"), None

        live_pr_files = gate._fetch_pr_files(repo, str(pr_num), reviewer_token, http_fn)
    except Exception as exc:
        if _is_transient_infra_error(exc):
            return _defer_infra(str(exc))
        raise

    # 3. Check in-batch/recent-queue duplicate & incumbent BEFORE calling evaluate_eligibility
    # (closes the race window between back-to-back merges before competition-data updates!).
    if canon_sha in in_batch_hashes.get(case_key, set()):
        try:
            body = gate.format_graceful_close_comment(
                classification="VERIFIED_DUPLICATE",
                res=res,
                incumbent_cost=in_batch_incumbents.get(case_key),
                existing_record_note="already accepted in this queue/ledger",
            )
            gate.maybe_close_verified_non_winning_pr(
                repo=repo,
                pr_number=pr_num,
                expected_head=head_sha,
                live_pr=live_pr,
                live_pr_files=live_pr_files,
                classification="VERIFIED_DUPLICATE",
                comment_body=body,
                token=reviewer_token,
                http_fn=http_fn,
                post_comment_fn=_post_pr_comment,
            )
        except Exception:
            pass
        return "DUPLICATE", _make_processed_record(ticket, terminal_state="DUPLICATE", reason="duplicate_canonical_sbean_sha256"), None

    batch_inc = in_batch_incumbents.get(case_key)
    if batch_inc is not None and cost >= batch_inc:
        try:
            cls = gate.classify_non_winning_verified(res=res, batch_incumbent=batch_inc)
            body = gate.format_graceful_close_comment(
                classification=cls or "VERIFIED_SUPERSEDED",
                res=res,
                incumbent_cost=batch_inc,
                incumbent_source="live_incumbent",
            )
            gate.maybe_close_verified_non_winning_pr(
                repo=repo,
                pr_number=pr_num,
                expected_head=head_sha,
                live_pr=live_pr,
                live_pr_files=live_pr_files,
                classification=cls,
                comment_body=body,
                token=reviewer_token,
                http_fn=http_fn,
                post_comment_fn=_post_pr_comment,
            )
        except Exception:
            pass
        return "SUPERSEDED", _make_processed_record(ticket, terminal_state="SUPERSEDED", reason=f"cost_{cost}_not_lt_incumbent_{batch_inc}"), None

    # 4. Run full 14-predicate gate check (without re-checking already-verified signature twice).
    report = gate.evaluate_eligibility(
        res=res,
        signed=signed,
        pr_number=pr_num,
        expected_head=head_sha,
        live_pr=live_pr,
        live_pr_files=live_pr_files,
        verifier_root=verifier_root,
        keyring_path=keyring_path,
        check_live_incumbent=check_live_incumbent,
    )
    if not report["eligible"]:
        reasons = [str(r) for r in (report.get("rejection_reasons") or [])]
        joined = ", ".join(reasons)
        if any("duplicate_canonical_sbean_sha256" in r for r in reasons):
            tstate = "DUPLICATE"
        elif any("live_pr_head_match" in r for r in reasons):
            tstate = "STALE_HEAD"
        elif any("live_incumbent_beaten" in r and "lookup_failed" not in r for r in reasons):
            tstate = "SUPERSEDED"
        else:
            tstate = "INVALID"
        issue_num = rpv.lookup_research_issue_number(verifier_root, rid, sver, cid)
        cls = (
            gate.classify_non_winning_verified(res=res, report=report, is_duplicate=(tstate == "DUPLICATE"))
            if tstate in {"DUPLICATE", "SUPERSEDED"}
            else None
        )
        try:
            if cls is not None:
                body = gate.format_graceful_close_comment(
                    classification=cls,
                    res=res,
                    incumbent_cost=report.get("live_incumbent_cost")
                    if report.get("live_incumbent_cost") is not None
                    else res.get("incumbent_cost"),
                    incumbent_source=report.get("live_incumbent_source") or res.get("incumbent_source"),
                )
                gate.maybe_close_verified_non_winning_pr(
                    repo=repo,
                    pr_number=pr_num,
                    expected_head=head_sha,
                    live_pr=live_pr,
                    live_pr_files=live_pr_files,
                    classification=cls,
                    comment_body=body,
                    token=reviewer_token,
                    http_fn=http_fn,
                    post_comment_fn=_post_pr_comment,
                )
            else:
                _post_pr_comment(
                    gate._format_verification_comment(
                        res=res,
                        signed=signed,
                        report=report,
                        issue_num=issue_num,
                        status_note=f"not merged ({tstate.lower()})",
                    )
                )
        except Exception:
            pass
        return tstate, _make_processed_record(ticket, terminal_state=tstate, reason=joined[:280]), None

    if not reviewer_token.strip():
        return _defer_infra("missing_reviewer_credential")
    if not dispatch_token.strip():
        return _defer_infra("missing_dispatch_credential")

    merge_state = str(live_pr.get("mergeable_state") or "").strip().lower()
    if merge_state == "unknown":
        # GitHub REST lazily starts computing mergeable_state on the first fetch
        # after main moves; retry up to 3 times before deferring as transient infra.
        for _ in range(3):
            sleep_fn(2.0)
            try:
                _, refreshed_pr = http_fn(
                    "GET",
                    f"https://api.github.com/repos/{repo}/pulls/{pr_num}",
                    reviewer_token,
                )
            except Exception as exc:
                if _is_transient_infra_error(exc):
                    return _defer_infra(str(exc))
                raise
            if not isinstance(refreshed_pr, Mapping):
                return _defer_infra("unexpected_live_pr_response")
            live_pr = refreshed_pr
            live_head = str((live_pr.get("head") or {}).get("sha") or "").lower()
            if live_head != head_sha:
                try:
                    _post_pr_comment(
                        f"### Race to Zero Publication Queue Notice\n"
                        f"- Queued commit `{head_sha[:12]}` was superseded by new PR head `{live_head[:12]}` before merge.\n"
                        f"- The newer head commit will be screened and verified independently."
                    )
                except Exception:
                    pass
                return (
                    "STALE_HEAD",
                    _make_processed_record(ticket, terminal_state="STALE_HEAD", reason=f"head_moved:{live_head[:12]}"),
                    None,
                )
            merge_state = str(live_pr.get("mergeable_state") or "").strip().lower()
            if merge_state != "unknown":
                break
        if merge_state == "unknown":
            return _defer_infra("mergeable_state_unknown")

    # 5. Approve via dedicated App token + squash merge (NO --admin!).
    try:
        receipt_digest = gate._receipt_sha256(signed)
        review_body = rpv._CLOSING_KEYWORD_RE.sub(
            "ref ",
            (
                f"Automated Lean 4.14.0 verification approved commit `{head_sha}`.\n"
                f"- Theorem: `{rpv.sanitize_comment_text(res.get('theorem'), max_len=160)}`\n"
                f"- Axioms: `{rpv.sanitize_comment_text(', '.join(res.get('axioms') or []), max_len=120)}`\n"
                f"- Canonical Safe Bean SHA-256: `{canon_sha}`\n"
                f"- Signed receipt SHA-256: `{receipt_digest}`"
            ),
        )
        http_fn(
            "POST",
            f"https://api.github.com/repos/{repo}/pulls/{pr_num}/reviews",
            reviewer_token.strip(),
            payload={"event": "APPROVE", "commit_id": head_sha, "body": review_body},
        )
        merge_env = {**os.environ, "GH_TOKEN": reviewer_token.strip()}
        run_cmd(
            [
                "gh", "pr", "merge", str(pr_num), "--repo", repo,
                "--squash", "--match-head-commit", head_sha,
            ],
            check=True,
            env=merge_env,
            capture_output=True,
            text=True,
        )
        _, post_pr = http_fn("GET", f"https://api.github.com/repos/{repo}/pulls/{pr_num}", reviewer_token)
        if not isinstance(post_pr, Mapping) or post_pr.get("merged") is not True:
            return _defer_infra("merge_not_confirmed_live")
        merge_commit_sha = str(post_pr.get("merge_commit_sha") or "").strip().lower()
        if not _SHA40_RE.fullmatch(merge_commit_sha):
            return _defer_infra(f"invalid_merge_commit_sha:{merge_commit_sha}")
    except subprocess.CalledProcessError as exc:
        detail = f"{exc.stderr or ''} {exc.stdout or ''}".strip()[:300]
        if gate._is_transient_merge_error(exc):
            return _defer_infra(f"transient_merge_error:{detail}")
        raise RuntimeError(f"Non-transient merge failure for PR #{pr_num}: {detail}") from exc
    except Exception as exc:
        if _is_transient_infra_error(exc):
            return _defer_infra(str(exc))
        raise

    # 6. Immediately update in-batch state so subsequent competing tickets see this winner!
    prev = in_batch_incumbents.get(case_key)
    if prev is None or cost < prev:
        in_batch_incumbents[case_key] = cost
    in_batch_hashes.setdefault(case_key, set()).add(canon_sha)
    published_pr_numbers.add(pr_num)

    # 7. Post PR comment embedding signed receipt JSON (for reconcile-submissions recovery safety).
    issue_num = res.get("research_issue_number")
    if not isinstance(issue_num, int) or isinstance(issue_num, bool) or issue_num < 1:
        issue_num = rpv.lookup_research_issue_number(verifier_root, rid, sver, cid)
    try:
        _post_pr_comment(
            gate._format_verification_comment(
                res=res,
                signed=signed,
                report=report,
                issue_num=issue_num,
                merge_commit_sha=merge_commit_sha,
                status_note="approved, merged, and dispatched (durable queue)",
                embed_receipt=True,
            )
        )
    except Exception:
        pass

    # 8. Best-effort idempotent Research Issue update.
    if isinstance(issue_num, int) and not isinstance(issue_num, bool) and issue_num >= 1:
        try:
            existing_comments = gate._fetch_issue_comments(repo, issue_num, reviewer_token.strip(), http_fn)
            if not any(merge_commit_sha in str(c.get("body") or "").lower() for c in existing_comments):
                issue_body = gate._format_research_issue_update(
                    res=res,
                    pr_num=str(pr_num),
                    merge_commit_sha=merge_commit_sha,
                    previous_incumbent=report.get("live_incumbent_cost")
                    if report.get("live_incumbent_cost") is not None
                    else batch_inc,
                )
                http_fn(
                    "POST",
                    f"https://api.github.com/repos/{repo}/issues/{issue_num}/comments",
                    reviewer_token.strip(),
                    payload={"body": issue_body},
                )
        except Exception:
            pass

    # 9. Dispatch race-to-zero-engine/publish-competition-data.yml.
    receipt_b64 = base64.b64encode(
        json.dumps(signed, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    try:
        d_status, _ = http_fn(
            "POST",
            gate._DATA_LANE_WORKFLOW_URL,
            dispatch_token.strip(),
            payload={
                "ref": "main",
                "inputs": {
                    "pr_number": str(pr_num),
                    "pr_head_sha": head_sha,
                    "merge_commit_sha": merge_commit_sha,
                    "submission_id": str(ticket["submission_id"]),
                    "race_id": rid,
                    "spec_version": str(sver),
                    "receipt_json_b64": receipt_b64,
                },
            },
        )
        if 200 <= int(d_status) < 300:
            return (
                "PUBLISHED",
                _make_processed_record(
                    ticket,
                    terminal_state="PUBLISHED",
                    reason="approved_merged_dispatched",
                    merge_commit_sha=merge_commit_sha,
                    dispatch_http_status=int(d_status),
                ),
                None,
            )
        reason = f"data_lane_dispatch_http_{d_status}"
    except Exception as exc:
        reason = f"data_lane_dispatch_error:{str(exc)[:180]}"

    return (
        "PUBLISHED_PENDING_DATA_RECONCILE",
        _make_processed_record(
            ticket,
            terminal_state="PUBLISHED_PENDING_DATA_RECONCILE",
            reason=reason,
            merge_commit_sha=merge_commit_sha,
        ),
        None,
    )


def drain_queue_dir(
    *,
    queue_dir: Path,
    repo: str = DEFAULT_REPO,
    verifier_root: Path,
    keyring_path: Path | None = None,
    ledger_path: Path | None = None,
    reviewer_token: str,
    dispatch_token: str,
    max_batch: int = 15,
    max_seconds: int = 840,
    http_fn: Callable[..., tuple[int, Any]] = gate._http_json,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    verify_receipt_fn: Callable[..., tuple[bool, str | None]] = verify_ticket_receipt,
    checkpoint_fn: Callable[[int, str, Mapping[str, Any] | None, Mapping[str, Any] | None], None] | None = None,
    check_live_incumbent: bool = True,
    now_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Drain pending tickets serially from `queue_dir` in fair lowest-cost-first order."""
    eff_ledger = ledger_path or (verifier_root / "events" / "ledger.jsonl")
    pending, processed = load_queue_dir(queue_dir)
    in_batch_incumbents, in_batch_hashes, published_prs = _seed_in_batch_state(eff_ledger, processed)

    ordered = order_pending_tickets([t for t in pending if "_corrupt_path" not in t])
    corrupt = [t for t in pending if "_corrupt_path" in t]

    start = now_fn()
    by_state: dict[str, int] = {}
    by_contributor: dict[str, dict[str, int]] = {}
    results: list[dict[str, Any]] = []
    processed_count = 0

    for c_item in corrupt:
        c_path = queue_dir / str(c_item["_corrupt_path"])
        if c_path.is_file():
            c_path.unlink()
        by_state["INVALID"] = by_state.get("INVALID", 0) + 1
        processed_count += 1

    for ticket in ordered:
        if processed_count >= max_batch or (now_fn() - start) >= max_seconds:
            break
        owner_label = str(ticket.get("owner_handle") or "unknown")
        pr_num = int(ticket.get("pr_number") or 0)
        head_sha = str(ticket.get("pr_head_sha") or "").lower()

        action, proc_rec, updated_pending = _process_single_ticket(
            ticket=ticket,
            repo=repo,
            verifier_root=verifier_root,
            keyring_path=keyring_path,
            reviewer_token=reviewer_token,
            dispatch_token=dispatch_token,
            in_batch_incumbents=in_batch_incumbents,
            in_batch_hashes=in_batch_hashes,
            published_pr_numbers=published_prs,
            http_fn=http_fn,
            run_cmd=run_cmd,
            verify_receipt_fn=verify_receipt_fn,
            check_live_incumbent=check_live_incumbent,
            sleep_fn=sleep_fn,
        )
        _apply_ticket_transition_dir(
            queue_dir,
            pr_number=pr_num,
            expected_head_sha=head_sha,
            processed_record=proc_rec,
            updated_pending_ticket=updated_pending,
        )
        if checkpoint_fn is not None:
            checkpoint_fn(pr_num, head_sha, proc_rec, updated_pending)
        by_state[action] = by_state.get(action, 0) + 1
        by_contributor.setdefault(owner_label, {})
        by_contributor[owner_label][action] = by_contributor[owner_label].get(action, 0) + 1
        results.append({
            "pr_number": pr_num,
            "owner_handle": owner_label,
            "race_id": ticket.get("race_id"),
            "case_id": ticket.get("case_id"),
            "cost": ticket.get("cost"),
            "action": action,
            "merge_commit_sha": proc_rec.get("merge_commit_sha") if proc_rec else None,
        })
        processed_count += 1

    remaining_pending, _ = load_queue_dir(queue_dir)
    return {
        "ok": True,
        "processed_count": processed_count,
        "remaining_pending_count": len(remaining_pending),
        "by_terminal_state": by_state,
        "by_contributor": by_contributor,
        "results": results,
    }


def dispatch_drain_workflow(
    *,
    repo: str,
    token: str,
    http_fn: Callable[..., tuple[int, Any]] = gate._http_json,
) -> int:
    url = f"https://api.github.com/repos/{repo}/actions/workflows/{DRAIN_WORKFLOW_FILE}/dispatches"
    status, _ = http_fn("POST", url, token.strip(), payload={"ref": "main"})
    return int(status)


def fetch_queue_status(*, repo: str, branch: str, token: str) -> dict[str, Any]:
    safe_b = _safe_branch(branch)
    remote_url = f"https://github.com/{repo}.git"
    env = _git_env_with_token(token)
    with tempfile.TemporaryDirectory(prefix="rtz_qstat_") as tmp:
        work = Path(tmp)
        _git(["init", "-b", safe_b], cwd=work, env=env)
        ls = _git(["ls-remote", "--exit-code", "--heads", remote_url, safe_b], cwd=work, env=env, check=False)
        if ls.returncode != 0:
            return {"ok": True, "branch_exists": False, "pending_count": 0, "processed_count": 0, "pending_by_contributor": {}, "pending_prs": []}
        _git(["fetch", "--depth=1", remote_url, f"refs/heads/{safe_b}"], cwd=work, env=env)
        _git(["checkout", "-B", safe_b, "FETCH_HEAD"], cwd=work, env=env)
        pending, processed = load_queue_dir(work)
    pending_by_contrib: dict[str, int] = {}
    for t in pending:
        h = str(t.get("owner_handle") or "unknown")
        pending_by_contrib[h] = pending_by_contrib.get(h, 0) + 1
    proc_by_state: dict[str, int] = {}
    for r in processed:
        s = str(r.get("terminal_state") or "UNKNOWN")
        proc_by_state[s] = proc_by_state.get(s, 0) + 1
    return {
        "ok": True,
        "branch_exists": True,
        "pending_count": len(pending),
        "processed_count": len(processed),
        "pending_by_contributor": pending_by_contrib,
        "processed_by_state": proc_by_state,
        "pending_prs": sorted(int(t.get("pr_number") or 0) for t in pending if int(t.get("pr_number") or 0) > 0),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Durable publication queue for verified Race to Zero PRs.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enq = sub.add_parser("enqueue", help="Persist a verified ticket onto publish-queue-state.")
    p_enq.add_argument("--repo", default=DEFAULT_REPO)
    p_enq.add_argument("--branch", default=DEFAULT_QUEUE_BRANCH)
    p_enq.add_argument("--pr-number", required=True, type=int)
    p_enq.add_argument("--expected-head-sha", required=True)
    p_enq.add_argument("--verification-result", required=True)
    p_enq.add_argument("--signed-receipt", required=True)
    p_enq.add_argument("--owner-id", type=int, default=None)
    p_enq.add_argument("--owner-handle", default="unknown")
    p_enq.add_argument("--dispatch-drain", action="store_true")

    p_drn = sub.add_parser("drain", help="Serially validate, merge, and dispatch queued tickets.")
    p_drn.add_argument("--repo", default=DEFAULT_REPO)
    p_drn.add_argument("--branch", default=DEFAULT_QUEUE_BRANCH)
    p_drn.add_argument("--verifier-root", required=True)
    p_drn.add_argument("--keyring", default=None)
    p_drn.add_argument("--max-batch", type=int, default=15)
    p_drn.add_argument("--max-seconds", type=int, default=840)
    p_drn.add_argument("--report-out", default=None)
    p_drn.add_argument("--redispatch-if-remaining", action="store_true")

    p_st = sub.add_parser("status", help="Inspect publish-queue-state pending and processed counts.")
    p_st.add_argument("--repo", default=DEFAULT_REPO)
    p_st.add_argument("--branch", default=DEFAULT_QUEUE_BRANCH)

    args = parser.parse_args(argv)
    if args.cmd == "status":
        tok = os.environ.get("GH_TOKEN", "").strip()
        print(json.dumps(fetch_queue_status(repo=args.repo, branch=args.branch, token=tok), indent=2, sort_keys=True))
        return 0

    if args.cmd == "enqueue":
        git_token = os.environ.get("GH_QUEUE_TOKEN", "").strip() or os.environ.get("GH_TOKEN", "").strip()
        if not git_token:
            raise SystemExit("ERROR: GH_QUEUE_TOKEN or GH_TOKEN is required to enqueue.")
        res = rpv.parse_strict_json_bytes(Path(args.verification_result).read_bytes(), label="verification-result.json")
        signed = rpv.parse_strict_json_bytes(Path(args.signed_receipt).read_bytes(), label="signed-receipt.json")
        owner_id = args.owner_id
        owner_handle = args.owner_handle
        if owner_id is None or owner_handle == "unknown":
            try:
                _, pr_meta = gate._http_json("GET", f"https://api.github.com/repos/{args.repo}/pulls/{args.pr_number}", git_token)
                if isinstance(pr_meta, Mapping) and isinstance(pr_meta.get("user"), Mapping):
                    u = pr_meta["user"]
                    if isinstance(u.get("id"), int):
                        owner_id = int(u["id"])
                    if u.get("login"):
                        owner_handle = str(u["login"])
            except Exception:
                pass
        ticket = build_ticket(
            pr_number=args.pr_number,
            pr_head_sha=args.expected_head_sha,
            verification_result=res,
            signed_receipt=signed,
            owner_id=owner_id,
            owner_handle=owner_handle,
        )
        enq_status = _sync_branch_apply_and_push(
            repo=args.repo,
            branch=args.branch,
            token=git_token,
            commit_message=f"queue: enqueue PR #{args.pr_number} ({args.expected_head_sha[:8]})",
            mutate_fn=lambda wd: (lambda ok_reason: (ok_reason[0], ok_reason[1]))(enqueue_ticket_dir(wd, ticket)),
        )
        drain_status: int | str | None = None
        if args.dispatch_drain:
            dispatch_tok = os.environ.get("GH_DRAIN_DISPATCH_TOKEN", "").strip() or git_token
            for attempt in range(3):
                try:
                    drain_status = dispatch_drain_workflow(repo=args.repo, token=dispatch_tok)
                    break
                except Exception as exc:
                    drain_status = f"deferred:{str(exc)[:120]}"
                    if attempt < 2:
                        time.sleep(1.5 * (attempt + 1))
        print(json.dumps({
            "ok": True,
            "pr_number": args.pr_number,
            "pr_head_sha": args.expected_head_sha.lower(),
            "enqueue_status": enq_status,
            "branch": args.branch,
            "drain_dispatch": drain_status,
        }, indent=2, sort_keys=True))
        return 0

    if args.cmd == "drain":
        reviewer_token = os.environ.get("GH_REVIEW_MERGE_TOKEN", "").strip() or os.environ.get("GH_TOKEN", "").strip()
        dispatch_token = (
            os.environ.get("RTZ_APP_DISPATCH_TOKEN", "").strip()
            or os.environ.get("RTZ_DATA_LANE_DISPATCH_TOKEN", "").strip()
        )
        git_token = reviewer_token
        if not git_token:
            raise SystemExit("ERROR: GH_REVIEW_MERGE_TOKEN or GH_TOKEN is required to drain.")

        remote_url = f"https://github.com/{args.repo}.git"
        safe_b = _safe_branch(args.branch)
        env = _git_env_with_token(git_token)

        def _checkpoint(pr_num: int, head_sha: str, proc_rec: Mapping[str, Any] | None, upd_pend: Mapping[str, Any] | None) -> None:
            _sync_branch_apply_and_push(
                repo=args.repo,
                branch=safe_b,
                token=git_token,
                commit_message=f"queue: update PR #{pr_num} ({head_sha[:8]}) -> {(proc_rec or {}).get('terminal_state', 'RETRY_INFRA')}",
                mutate_fn=lambda wd: (
                    _apply_ticket_transition_dir(
                        wd,
                        pr_number=pr_num,
                        expected_head_sha=head_sha,
                        processed_record=proc_rec,
                        updated_pending_ticket=upd_pend,
                    ),
                    None,
                ),
            )

        with tempfile.TemporaryDirectory(prefix="rtz_drain_") as tmp:
            work = Path(tmp)
            _git(["init", "-b", safe_b], cwd=work, env=env)
            ls = _git(["ls-remote", "--exit-code", "--heads", remote_url, safe_b], cwd=work, env=env, check=False)
            if ls.returncode == 0:
                _git(["fetch", "--depth=1", remote_url, f"refs/heads/{safe_b}"], cwd=work, env=env)
                _git(["checkout", "-B", safe_b, "FETCH_HEAD"], cwd=work, env=env)
            summary = drain_queue_dir(
                queue_dir=work,
                repo=args.repo,
                verifier_root=Path(args.verifier_root),
                keyring_path=Path(args.keyring) if args.keyring else None,
                reviewer_token=reviewer_token,
                dispatch_token=dispatch_token,
                max_batch=args.max_batch,
                max_seconds=args.max_seconds,
                checkpoint_fn=_checkpoint,
            )

        if args.redispatch_if_remaining and summary["remaining_pending_count"] > 0:
            try:
                summary["redispatch_status"] = dispatch_drain_workflow(repo=args.repo, token=reviewer_token)
            except Exception as exc:
                summary["redispatch_status"] = f"deferred:{str(exc)[:120]}"

        if args.report_out:
            Path(args.report_out).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
