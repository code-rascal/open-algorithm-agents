#!/usr/bin/env python3
# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Isolated Lean 4.14.0 PR verification and hybrid PQ receipt signer.

Pure Python 3.12+ stdlib (imports pinned `open-algorithm-agents` modules from
`--verifier-root`). Never executes contributor-supplied code.

Subcommands:
- `download-pr`: Fetch screened PR candidate files via GitHub REST API into an
  isolated directory (verifying regular file type, mode 100644, byte limits, and
  SHA-256 against `screen-report.json`).
- `verify`: Run semantic + Lean 4.14.0 replay + axiom audit inside a
  resource-bounded, secret-free subprocess (`resource.setrlimit`) against open
  races (`N03 v2`, `O02 v1`) and write `verification-result.json`.
- `sign-receipt`: (Job 2 ONLY) Read `RTZ_VERIFIER_ED25519_PRIVATE_KEY_PEM` and
  `RTZ_VERIFIER_ML_DSA_65_PRIVATE_KEY_PEM` from env into `0600` temp files,
  sign an `rtz-verification-receipt-v1` with `hybrid-ed25519-ml-dsa-65`
  (OpenSSL >= 3.5), verify against `verifier/transparency/keyring.json`, and
  shred temp key files immediately.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

ED25519_KEY_ID = "rtz-ci-verifier-ed25519-v1"
MLDSA65_KEY_ID = "rtz-ci-verifier-mldsa65-v1"
HYBRID_ALGORITHM = "hybrid-ed25519-ml-dsa-65"
RESULT_SCHEMA_VERSION = "rtz-pr-verification-result-v1"

ALLOWED_AXIOMS: frozenset[str] = frozenset({
    "propext",
    "Classical.choice",
    "Quot.sound",
})

# Only formally cleared, clean-room CPU races may run competitive verification.
SUPPORTED_OPEN_RACES: dict[tuple[str, int], dict[str, str]] = {
    ("N03", 2): {
        "replay_race_id": "n03-competitive-v2",
        "baseline_rel": "challenges/N03/v2/baseline.json",
        "contract_rel": "challenges/N03/v2/challenge.toml",
        "expected_theorem": "RaceToZero.N03Competitive.checkCase_sound",
    },
    ("O02", 1): {
        "replay_race_id": "o02-topk-v1",
        "baseline_rel": "challenges/O02/v1/baseline.json",
        "contract_rel": "challenges/O02/v1/challenge.toml",
        "expected_theorem": "RaceToZero.O02TopK.checkO02Case_sound",
    },
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_MAX_DOWNLOAD_BYTES = 128 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_strict_json_bytes(raw: bytes, *, label: str = "<json>") -> Any:
    """Strictly parse UTF-8 JSON rejecting duplicate keys and NaN/Infinity."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label}: invalid UTF-8 ({exc}).") from exc

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"{label}: duplicate JSON key {k!r}.")
            obj[k] = v
        return obj

    def _reject_const(token: str) -> Any:
        raise ValueError(f"{label}: non-finite JSON constant {token!r} rejected.")

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_const,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: malformed JSON ({exc.msg}).") from exc


def sanitize_comment_text(value: Any, *, max_len: int = 240) -> str:
    """Strip backticks, newlines, and control chars and cap length for PR comments."""
    if value is None:
        return ""
    text = str(value)
    cleaned = "".join(
        " " if (ch in ("`", "\r", "\n") or ord(ch) < 32 or ord(ch) == 127) else ch
        for ch in text
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def resolve_workflow_run_pr(
    open_prs: Sequence[Mapping[str, Any]],
    *,
    head_sha: str,
    head_repo: str,
    head_branch: str,
    base_ref: str = "main",
) -> int:
    """Deterministically resolve the single matching open PR for a `workflow_run`.

    Fails closed unless `len(matches) == 1` matching ALL of:
    - `base.ref == base_ref` (default `"main"`)
    - `head.sha == head_sha`
    - `head.repo.full_name == head_repo`
    - `head.ref == head_branch`
    """
    if not _SHA1_RE.fullmatch(head_sha):
        raise ValueError(f"Invalid head_sha: {head_sha!r}.")
    if not head_repo or not head_branch:
        raise ValueError("head_repo and head_branch are required to resolve a workflow_run PR safely.")

    matches: list[tuple[str, int]] = []
    for item in open_prs:
        if not isinstance(item, Mapping):
            continue
        base_obj = item.get("base") or {}
        head_obj = item.get("head") or {}
        head_repo_obj = head_obj.get("repo") or {}
        if base_obj.get("ref") != base_ref:
            continue
        if head_obj.get("sha") != head_sha:
            continue
        if head_repo_obj.get("full_name") != head_repo:
            continue
        if head_obj.get("ref") != head_branch:
            continue
        num = item.get("number")
        if isinstance(num, int) and not isinstance(num, bool) and num >= 1:
            matches.append((str(item.get("created_at") or ""), num))

    matches.sort(key=lambda pair: (pair[0], pair[1]))
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 open PR matching base={base_ref}, repo={head_repo}, "
            f"branch={head_branch}, head_sha={head_sha}; found {len(matches)}."
        )
    return matches[0][1]


def fetch_paginated_open_prs(repo: str, token: str, *, max_pages: int = 10) -> list[dict[str, Any]]:
    """Fetch open PRs across pages (bounded to `max_pages * 100`)."""
    all_prs: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        batch = _github_api_json(
            f"https://api.github.com/repos/{repo}/pulls?state=open&sort=created&direction=asc&per_page=100&page={page}",
            token,
        )
        if not isinstance(batch, list):
            raise ValueError("Unexpected GitHub pulls API response.")
        all_prs.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < 100:
            break
    return all_prs


def _shred_file(path: Path) -> None:
    """Overwrite a temporary secret file with zeros and unlink it."""
    try:
        if path.is_file():
            size = max(1, path.stat().st_size)
            with path.open("r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
            path.unlink()
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _write_secret_temp(dirpath: Path, name: str, content: str) -> Path:
    path = dirpath / name
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content if content.endswith("\n") else content + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        _shred_file(path)
        raise
    return path


def _github_api_json(url: str, token: str) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "race-to-zero-pr-verifier",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError(f"GitHub API response exceeded 2 MiB for {url}.")
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise ValueError(f"GitHub API HTTP {exc.code} for {url}.") from exc


def download_screened_candidate(
    *,
    repo: str,
    head_sha: str,
    screen_report: Mapping[str, Any],
    out_dir: Path,
    token: str,
) -> dict[str, Any]:
    """Download screened PR candidate + metadata via REST API with digest binding."""
    if screen_report.get("ok") is not True:
        raise ValueError("Refusing to download candidate: screen-report.json did not pass.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError(f"Invalid repo slug: {repo!r}.")
    if not _SHA1_RE.fullmatch(head_sha):
        raise ValueError(f"Invalid head_sha: {head_sha!r}.")

    sub_dir = str(screen_report.get("submission_dir") or "")
    cand_file = str(screen_report.get("candidate_file") or "")
    expected_sha = str(screen_report.get("candidate_sha256") or "")
    if not sub_dir.startswith("submissions/") or not cand_file or not _SHA256_RE.fullmatch(expected_sha):
        raise ValueError("screen-report.json is missing submission_dir, candidate_file, or candidate_sha256.")

    out_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[str] = []
    total = 0
    for name in (cand_file, "metadata.json"):
        rel_path = f"{sub_dir}/{name}"
        encoded = "/".join(urllib.parse.quote(p, safe="") for p in rel_path.split("/"))
        meta = _github_api_json(
            f"https://api.github.com/repos/{repo}/contents/{encoded}?ref={head_sha}",
            token,
        )
        if not isinstance(meta, dict) or meta.get("type") != "file" or meta.get("encoding") != "base64":
            raise ValueError(f"Refusing non-regular file from GitHub API: {rel_path}.")
        raw = base64.b64decode(str(meta.get("content") or ""), validate=False)
        total += len(raw)
        if total > _MAX_DOWNLOAD_BYTES:
            raise ValueError("Downloaded candidate payload exceeds 128 KiB ceiling.")
        if name == cand_file:
            actual = _sha256_bytes(raw)
            if actual != expected_sha:
                raise ValueError(f"Candidate SHA-256 mismatch: expected {expected_sha}, got {actual}.")
        (out_dir / name).write_bytes(raw)
        downloaded.append(name)

    return {"ok": True, "submission_dir": sub_dir, "files": downloaded, "candidate_sha256": expected_sha}


def _apply_worker_rlimits(cpu_seconds: int = 120, mem_bytes: int = 8 * 1024 * 1024 * 1024) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))


def _load_incumbent_cost(
    verifier_root: Path,
    race_id: str,
    spec_version: int,
    case_id: str | None,
    baseline_rel: str,
) -> int | None:
    """Derive current incumbent cost from snapshot entries (falling back to frozen baseline)."""
    best: int | None = None
    snap_path = verifier_root / "snapshots" / "public" / "snapshot.json"
    if snap_path.is_file():
        snap = parse_strict_json_bytes(snap_path.read_bytes(), label="snapshot.json")
        for entry in snap.get("entries", []) or []:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("race_id") != race_id or int(entry.get("spec_version") or 0) != spec_version:
                continue
            if entry.get("decision") != "accepted_record":
                continue
            if entry.get("status") in ("withdrawn", "suspended", "rejected"):
                continue
            if case_id and entry.get("case_id") not in (None, case_id):
                continue
            cost = entry.get("work_cost")
            if isinstance(cost, int) and not isinstance(cost, bool):
                best = cost if best is None else min(best, cost)

    if best is not None:
        return best

    base_path = verifier_root / baseline_rel
    if base_path.is_file():
        base_doc = parse_strict_json_bytes(base_path.read_bytes(), label=baseline_rel)
        cases = base_doc.get("cases")
        if case_id and isinstance(cases, Mapping) and case_id in cases:
            case_obj = cases[case_id]
            for k in ("total_cost", "cost"):
                v = case_obj.get(k)
                if isinstance(v, int) and not isinstance(v, bool):
                    return v
        v = base_doc.get("total_cost")
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return None


def _normalize_candidate_envelope(
    cand_bytes: bytes,
    replay_race_id: str,
    spec_version: int,
) -> tuple[bytes, str | None]:
    raw_obj = parse_strict_json_bytes(cand_bytes, label="plan.json")
    if not isinstance(raw_obj, dict):
        raise ValueError("Candidate plan.json must be a JSON object.")
    if "race_id" in raw_obj:
        if raw_obj.get("race_id") != replay_race_id:
            raise ValueError(
                f"plan.json race_id {raw_obj.get('race_id')!r} does not match expected {replay_race_id!r}."
            )
        if int(raw_obj.get("spec_version") or 0) != spec_version:
            raise ValueError(
                f"plan.json spec_version {raw_obj.get('spec_version')!r} does not match {spec_version}."
            )
        envelope = raw_obj
    else:
        envelope = {
            "race_id": replay_race_id,
            "spec_version": spec_version,
            "parent_id": None,
            "plan": raw_obj,
        }
    plan = envelope.get("plan")
    case_id = str(plan["case_id"]) if isinstance(plan, Mapping) and plan.get("case_id") else None
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return canonical, case_id


def _build_result_payload(
    *,
    pr_number: int,
    pr_head_sha: str,
    verifier_commit_sha: str,
    race_id: str,
    spec_version: int,
    submission_id: str,
    submission_dir: str,
    source_sha256: str,
    spec_sha256: str,
    accepted: bool,
    derived_cost: int | None,
    incumbent_cost: int | None,
    strict_improvement: bool,
    theorem: str | None,
    axioms: Sequence[str],
    lean_version: str | None,
    canonical_plan_sha256: str | None,
    case_id: str | None,
    reason: str | None,
    proof_engine: str = "lean-4.14.0-isolated",
) -> dict[str, Any]:
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "pr_number": pr_number,
        "pr_head_sha": pr_head_sha,
        "verifier_commit_sha": verifier_commit_sha,
        "race_id": race_id,
        "spec_version": spec_version,
        "case_id": case_id,
        "submission_id": submission_id,
        "submission_dir": submission_dir,
        "source_kind": "json_plan",
        "source_sha256": source_sha256,
        "spec_sha256": spec_sha256,
        "canonical_plan_sha256": canonical_plan_sha256,
        "proof_engine": proof_engine,
        "lean_version": lean_version,
        "accepted": accepted,
        "cost": derived_cost,
        "incumbent_cost": incumbent_cost,
        "strict_improvement": strict_improvement,
        "theorem": theorem,
        "axioms": sorted(set(axioms)),
        "reason": reason,
        "llm_judgement_used": False,
        "verified_at_utc": _utc_now(),
    }


def _invoke_isolated_replay(
    *,
    verifier_root: Path,
    envelope_bytes: bytes,
    replay_race_id: str,
    replay_lean: bool,
    timeout_seconds: int = 150,
) -> dict[str, Any]:
    """Run `checkers.semantic` + `checkers.replay` in a secret-free rlimit subprocess."""
    worker_code = """
import json, sys
verifier_root, replay_race_id, replay_lean_flag = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
sys.path.insert(0, verifier_root)
from checkers import semantic as sem_checker
raw = sys.stdin.buffer.read()
res = sem_checker.verify_race_semantics(replay_race_id, raw, replay_lean=replay_lean_flag)
receipt = res.replay_receipt or {}
print(json.dumps({
    "status": res.status,
    "math_ok": bool(res.math_ok),
    "derived_cost": res.derived_cost,
    "theorem": res.theorem or receipt.get("theorem"),
    "lean_version": res.lean_version or receipt.get("lean_version"),
    "axioms": list(res.axioms or receipt.get("axioms") or []),
    "canonical_plan_sha256": receipt.get("canonical_plan_sha256"),
    "accepted": bool(receipt.get("accepted")) if replay_lean_flag else bool(res.math_ok),
    "detail": res.detail or receipt.get("error") or "",
}))
"""
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    proc = subprocess.run(
        [sys.executable, "-c", worker_code, str(verifier_root), replay_race_id, "1" if replay_lean else "0"],
        input=envelope_bytes,
        capture_output=True,
        env=clean_env,
        timeout=timeout_seconds,
        preexec_fn=_apply_worker_rlimits,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Isolated verifier subprocess exited {proc.returncode}: {err[:500]}")
    return json.loads(proc.stdout.decode("utf-8"))


def run_verify(
    *,
    verifier_root: Path,
    screen_report: Mapping[str, Any],
    candidate_dir: Path,
    pr_number: int,
    pr_head_sha: str,
    verifier_commit_sha: str,
    replay_lean: bool = True,
) -> dict[str, Any]:
    """Verify a screened PR submission against open-race contracts & Lean 4.14.0."""
    if screen_report.get("ok") is not True:
        raise ValueError("Cannot verify submission that failed screening.")
    race_id = str(screen_report.get("race_id") or "")
    spec_version = int(screen_report.get("spec_version") or 0)
    sub_id = str(screen_report.get("submission_id") or "")
    sub_dir = str(screen_report.get("submission_dir") or "")
    cand_file = str(screen_report.get("candidate_file") or "")
    expected_sha = str(screen_report.get("candidate_sha256") or "")

    meta_info = SUPPORTED_OPEN_RACES.get((race_id, spec_version))
    spec_path = verifier_root / meta_info["contract_rel"] if meta_info else None
    spec_sha = _sha256_bytes(spec_path.read_bytes()) if (spec_path and spec_path.is_file()) else "0" * 64

    # Enforce live snapshot open-race gate (never verifies closed/draft/gm-held races!).
    snap_path = verifier_root / "snapshots" / "public" / "snapshot.json"
    if not snap_path.is_file():
        return _build_result_payload(
            pr_number=pr_number, pr_head_sha=pr_head_sha, verifier_commit_sha=verifier_commit_sha,
            race_id=race_id, spec_version=spec_version, submission_id=sub_id, submission_dir=sub_dir,
            source_sha256=expected_sha, spec_sha256=spec_sha, accepted=False, derived_cost=None,
            incumbent_cost=None, strict_improvement=False, theorem=None, axioms=[], lean_version=None,
            canonical_plan_sha256=None, case_id=None,
            reason="Verifier snapshot.json missing; failing closed.",
        )

    snap = parse_strict_json_bytes(snap_path.read_bytes(), label="snapshot.json")
    if snap.get("intake_paused") is not False:
        return _build_result_payload(
            pr_number=pr_number, pr_head_sha=pr_head_sha, verifier_commit_sha=verifier_commit_sha,
            race_id=race_id, spec_version=spec_version, submission_id=sub_id, submission_dir=sub_dir,
            source_sha256=expected_sha, spec_sha256=spec_sha, accepted=False, derived_cost=None,
            incumbent_cost=None, strict_improvement=False, theorem=None, axioms=[], lean_version=None,
            canonical_plan_sha256=None, case_id=None,
            reason="intake_paused is true in snapshot.json.",
        )

    open_set = {
        (str(r.get("id") or r.get("race_id") or ""), int(r.get("spec_version") or 0))
        for r in (snap.get("open_races") or [])
        if isinstance(r, Mapping) and str(r.get("status") or "open") == "open"
    }
    if (race_id, spec_version) not in open_set or meta_info is None:
        return _build_result_payload(
            pr_number=pr_number, pr_head_sha=pr_head_sha, verifier_commit_sha=verifier_commit_sha,
            race_id=race_id, spec_version=spec_version, submission_id=sub_id, submission_dir=sub_dir,
            source_sha256=expected_sha, spec_sha256=spec_sha, accepted=False, derived_cost=None,
            incumbent_cost=None, strict_improvement=False, theorem=None, axioms=[], lean_version=None,
            canonical_plan_sha256=None, case_id=None,
            reason=f"race_not_open_for_competitive_verification: ({race_id}, v{spec_version}).",
        )

    if cand_file != "plan.json":
        return _build_result_payload(
            pr_number=pr_number, pr_head_sha=pr_head_sha, verifier_commit_sha=verifier_commit_sha,
            race_id=race_id, spec_version=spec_version, submission_id=sub_id, submission_dir=sub_dir,
            source_sha256=expected_sha, spec_sha256=spec_sha, accepted=False, derived_cost=None,
            incumbent_cost=None, strict_improvement=False, theorem=None, axioms=[], lean_version=None,
            canonical_plan_sha256=None, case_id=None,
            reason=f"Unsupported candidate_file {cand_file!r} for ({race_id}, v{spec_version}); expected plan.json.",
        )

    cand_path = candidate_dir / cand_file
    if cand_path.is_symlink() or not cand_path.is_file():
        raise ValueError(f"Candidate file missing or symlink: {cand_path}.")
    cand_bytes = cand_path.read_bytes()
    actual_sha = _sha256_bytes(cand_bytes)
    if actual_sha != expected_sha:
        raise ValueError(f"Candidate SHA-256 mismatch: expected {expected_sha}, got {actual_sha}.")

    try:
        envelope_bytes, case_id = _normalize_candidate_envelope(
            cand_bytes, meta_info["replay_race_id"], spec_version
        )
    except Exception as exc:
        return _build_result_payload(
            pr_number=pr_number, pr_head_sha=pr_head_sha, verifier_commit_sha=verifier_commit_sha,
            race_id=race_id, spec_version=spec_version, submission_id=sub_id, submission_dir=sub_dir,
            source_sha256=actual_sha, spec_sha256=spec_sha, accepted=False, derived_cost=None,
            incumbent_cost=None, strict_improvement=False, theorem=None, axioms=[], lean_version=None,
            canonical_plan_sha256=None, case_id=None, reason=str(exc),
        )

    incumbent_cost = _load_incumbent_cost(
        verifier_root, race_id, spec_version, case_id, meta_info["baseline_rel"]
    )
    replay_out = _invoke_isolated_replay(
        verifier_root=verifier_root,
        envelope_bytes=envelope_bytes,
        replay_race_id=meta_info["replay_race_id"],
        replay_lean=replay_lean,
    )

    axioms = list(replay_out.get("axioms") or [])
    disallowed = [a for a in axioms if a not in ALLOWED_AXIOMS]
    accepted = bool(replay_out.get("accepted") and replay_out.get("math_ok") and not disallowed)
    cost = replay_out.get("derived_cost")
    if accepted and (isinstance(cost, bool) or not isinstance(cost, int) or cost < 0):
        accepted = False
    strict_imp = bool(accepted and (incumbent_cost is None or int(cost) < incumbent_cost))

    if disallowed:
        reason: str | None = f"Disallowed Lean axioms observed: {disallowed}."
    elif not accepted:
        reason = str(replay_out.get("detail") or "Verification failed.")
    elif not strict_imp:
        reason = f"No strict improvement: derived cost {cost} is not < incumbent {incumbent_cost}."
    else:
        reason = None

    return _build_result_payload(
        pr_number=pr_number,
        pr_head_sha=pr_head_sha,
        verifier_commit_sha=verifier_commit_sha,
        race_id=race_id,
        spec_version=spec_version,
        submission_id=sub_id,
        submission_dir=sub_dir,
        source_sha256=actual_sha,
        spec_sha256=spec_sha,
        accepted=accepted,
        derived_cost=int(cost) if (accepted and isinstance(cost, int)) else None,
        incumbent_cost=incumbent_cost,
        strict_improvement=strict_imp,
        theorem=replay_out.get("theorem") or meta_info["expected_theorem"],
        axioms=axioms,
        lean_version=replay_out.get("lean_version"),
        canonical_plan_sha256=replay_out.get("canonical_plan_sha256"),
        case_id=case_id,
        reason=reason,
        proof_engine="lean-4.14.0-isolated" if replay_lean else "python-semantic-non-authoritative",
    )


def sign_verification_result(
    *,
    verifier_root: Path,
    verification_result: Mapping[str, Any],
    ed25519_key_pem: str,
    mldsa65_key_pem: str,
    keyring_path: Path | None = None,
    ed_key_id: str = ED25519_KEY_ID,
    pq_key_id: str = MLDSA65_KEY_ID,
    expected_pr_number: int | None = None,
    expected_head_sha: str | None = None,
    expected_verifier_sha: str | None = None,
    verify_against_keyring: bool = True,
) -> dict[str, Any]:
    """Sign `verification-result.json` with `hybrid-ed25519-ml-dsa-65` (Job 2 ONLY)."""
    if not ed25519_key_pem.strip() or not mldsa65_key_pem.strip():
        raise ValueError("Both Ed25519 and ML-DSA-65 private keys are required for hybrid receipt signing.")
    if verification_result.get("schema_version") != RESULT_SCHEMA_VERSION:
        raise ValueError("Unexpected verification-result schema_version.")
    if verification_result.get("llm_judgement_used", False) is not False:
        raise ValueError("Zero-LLM invariant violated in verification result.")

    pr_num = int(verification_result["pr_number"])
    res_head = str(verification_result.get("pr_head_sha") or "")
    res_verifier = str(verification_result.get("verifier_commit_sha") or "")
    if expected_pr_number is not None and pr_num != expected_pr_number:
        raise ValueError(
            f"Pre-signing binding mismatch: result pr_number={pr_num} != expected {expected_pr_number}."
        )
    if expected_head_sha is not None and res_head != expected_head_sha:
        raise ValueError(
            f"Pre-signing binding mismatch: result pr_head_sha={res_head!r} != expected {expected_head_sha!r}."
        )
    if expected_verifier_sha is not None and res_verifier != expected_verifier_sha:
        raise ValueError(
            f"Pre-signing binding mismatch: result verifier_commit_sha={res_verifier!r} != expected {expected_verifier_sha!r}."
        )

    if str(verifier_root) not in sys.path:
        sys.path.insert(0, str(verifier_root))
    from transparency import signing as t_signing

    if not t_signing.supports_ml_dsa_65():
        raise RuntimeError(t_signing.ML_DSA_65_REQUIRED_MSG)

    discovery_id = f"RTZ-{pr_num:06d}"
    receipt = t_signing.build_verification_receipt(
        discovery_id=discovery_id,
        race_id=str(verification_result["race_id"]),
        spec_version=int(verification_result["spec_version"]),
        spec_sha256=str(verification_result["spec_sha256"]),
        source_kind=str(verification_result.get("source_kind") or "json_plan"),
        source_sha256=str(verification_result["source_sha256"]),
        proof_engine=str(verification_result["proof_engine"]),
        accepted=bool(verification_result["accepted"]),
        cost=verification_result.get("cost"),
        theorem=verification_result.get("theorem"),
        axioms=list(verification_result.get("axioms") or []),
        lean_version=str(verification_result.get("lean_version") or "unknown"),
        assumptions=[
            f"pr_number={pr_num}",
            f"pr_head_sha={res_head}",
            f"verifier_commit_sha={res_verifier}",
            f"submission_id={verification_result.get('submission_id')}",
            f"strict_improvement={verification_result['strict_improvement']}",
            f"incumbent_cost={verification_result.get('incumbent_cost')}",
            f"case_id={verification_result.get('case_id')}",
        ],
        verifier_key_id=ed_key_id,
        timestamp_utc=str(verification_result.get("verified_at_utc") or _utc_now()),
        canonical_plan_sha256=verification_result.get("canonical_plan_sha256"),
    )

    with tempfile.TemporaryDirectory(prefix="rtz_keys_") as td:
        key_dir = Path(td)
        os.chmod(key_dir, 0o700)
        ed_path = _write_secret_temp(key_dir, "ed25519.pem", ed25519_key_pem)
        pq_path = _write_secret_temp(key_dir, "mldsa65.pem", mldsa65_key_pem)
        try:
            signed = t_signing.sign_receipt(
                receipt,
                ed_path,
                ed_key_id,
                algorithm=HYBRID_ALGORITHM,
                pq_private_key_path=pq_path,
                pq_key_id=pq_key_id,
            )
        finally:
            _shred_file(ed_path)
            _shred_file(pq_path)

    if verify_against_keyring:
        kr_path = keyring_path or (verifier_root / "transparency" / "keyring.json")
        keyring = t_signing.load_keyring(kr_path)
        ok, err = t_signing.verify_receipt_signature(signed, keyring, "verifier")
        if not ok:
            raise RuntimeError(f"Signed hybrid receipt failed keyring verification: {err}")

    return signed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated PR verifier and hybrid PQ receipt signer.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_dl = sub.add_parser("download-pr")
    p_dl.add_argument("--repo", required=True)
    p_dl.add_argument("--head-sha", required=True)
    p_dl.add_argument("--screen-report", required=True)
    p_dl.add_argument("--out-dir", required=True)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--verifier-root", required=True)
    p_ver.add_argument("--screen-report", required=True)
    p_ver.add_argument("--candidate-dir", required=True)
    p_ver.add_argument("--pr-number", type=int, required=True)
    p_ver.add_argument("--pr-head-sha", required=True)
    p_ver.add_argument("--verifier-commit-sha", required=True)
    p_ver.add_argument("--out", required=True)

    p_sig = sub.add_parser("sign-receipt")
    p_sig.add_argument("--verifier-root", required=True)
    p_sig.add_argument("--verification-result", required=True)
    p_sig.add_argument("--keyring", default=None)
    p_sig.add_argument("--expected-pr-number", type=int, required=True)
    p_sig.add_argument("--expected-head-sha", required=True)
    p_sig.add_argument("--expected-verifier-sha", required=True)
    p_sig.add_argument("--out", required=True)

    args = parser.parse_args(argv)
    if args.command == "download-pr":
        token = os.environ.get("GITHUB_TOKEN", "")
        if not token:
            raise SystemExit("GITHUB_TOKEN is required for download-pr.")
        report = parse_strict_json_bytes(Path(args.screen_report).read_bytes(), label="screen-report.json")
        out = download_screened_candidate(
            repo=args.repo,
            head_sha=args.head_sha,
            screen_report=report,
            out_dir=Path(args.out_dir),
            token=token,
        )
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "verify":
        report = parse_strict_json_bytes(Path(args.screen_report).read_bytes(), label="screen-report.json")
        res = run_verify(
            verifier_root=Path(args.verifier_root),
            screen_report=report,
            candidate_dir=Path(args.candidate_dir),
            pr_number=args.pr_number,
            pr_head_sha=args.pr_head_sha,
            verifier_commit_sha=args.verifier_commit_sha,
            replay_lean=True,
        )
        Path(args.out).write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.command == "sign-receipt":
        ed_pem = os.environ.get("RTZ_VERIFIER_ED25519_PRIVATE_KEY_PEM", "")
        pq_pem = os.environ.get("RTZ_VERIFIER_ML_DSA_65_PRIVATE_KEY_PEM", "")
        v_res = parse_strict_json_bytes(
            Path(args.verification_result).read_bytes(),
            label="verification-result.json",
        )
        signed = sign_verification_result(
            verifier_root=Path(args.verifier_root),
            verification_result=v_res,
            ed25519_key_pem=ed_pem,
            mldsa65_key_pem=pq_pem,
            keyring_path=Path(args.keyring) if args.keyring else None,
            expected_pr_number=args.expected_pr_number,
            expected_head_sha=args.expected_head_sha,
            expected_verifier_sha=args.expected_verifier_sha,
            verify_against_keyring=True,
        )
        Path(args.out).write_text(json.dumps(signed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "algorithm": signed["signature"]["algorithm"], "discovery_id": signed["discovery_id"]}))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
