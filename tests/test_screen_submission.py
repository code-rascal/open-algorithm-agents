# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the pure-stdlib PR submission screener."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import screen_submission as screener


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_metadata(
    *,
    race_id: str = "M03",
    spec_version: int = 1,
    submission_id: str = "sub-test-001",
    track: str = "algorithm",
    candidate_file: str = "candidate.sbean",
    candidate_bytes: bytes,
    **overrides,
) -> dict:
    meta = {
        "schema_version": "rtz-submission-metadata-v1",
        "race_id": race_id,
        "spec_version": spec_version,
        "submission_id": submission_id,
        "track": track,
        "candidate_file": candidate_file,
        "candidate_sha256": _sha256(candidate_bytes),
        "parent_id": "baseline",
        "contract_sha256": "a" * 64,
        "authorship_mode": "ai_assisted",
        "unpaid_ack": True,
        "contribution_consent": True,
    }
    meta.update(overrides)
    return meta


def _json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, indent=2) + "\n").encode("utf-8")


class TestScreenSubmission(unittest.TestCase):
    def setUp(self) -> None:
        self.sbean_bytes = (FIXTURES_DIR / "valid_m03.sbean").read_bytes()
        self.plan_bytes = (FIXTURES_DIR / "valid_plan.json").read_bytes()
        self.obean_bytes = (FIXTURES_DIR / "valid_opt.obean").read_bytes()

    def test_repo_submissions_dir_has_no_fake_entries(self) -> None:
        entries = sorted(p.name for p in (REPO_ROOT / "submissions").iterdir())
        self.assertEqual(entries, ["README.md"])

    def test_valid_sbean_submission_passes(self) -> None:
        meta = _make_metadata(candidate_bytes=self.sbean_bytes)
        files = [
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/notes.md", content_bytes=b"Short factual note.\n"),
        ]
        res = screener.screen_pr_files(files)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(res.race_id, "M03")
        self.assertEqual(res.spec_version, 1)
        self.assertEqual(res.candidate_sha256, _sha256(self.sbean_bytes))

    def test_valid_plan_json_submission_passes(self) -> None:
        meta = _make_metadata(
            race_id="N03",
            spec_version=2,
            submission_id="sub-n03-002",
            candidate_file="plan.json",
            candidate_bytes=self.plan_bytes,
        )
        files = [
            screener.PRFileEntry("submissions/N03/v2/sub-n03-002/plan.json", content_bytes=self.plan_bytes),
            screener.PRFileEntry("submissions/N03/v2/sub-n03-002/metadata.json", content_bytes=_json_bytes(meta)),
        ]
        res = screener.screen_pr_files(files)
        self.assertTrue(res.ok, res.errors)

    def test_valid_obean_in_optimiser_track_passes(self) -> None:
        meta = _make_metadata(
            race_id="OPT-SEARCH",
            spec_version=1,
            submission_id="opt-sub-001",
            track="optimiser",
            candidate_file="candidate.obean",
            candidate_bytes=self.obean_bytes,
        )
        files = [
            screener.PRFileEntry("submissions/OPT-SEARCH/v1/opt-sub-001/candidate.obean", content_bytes=self.obean_bytes),
            screener.PRFileEntry("submissions/OPT-SEARCH/v1/opt-sub-001/metadata.json", content_bytes=_json_bytes(meta)),
        ]
        res = screener.screen_pr_files(files)
        self.assertTrue(res.ok, res.errors)

    def test_rejects_obean_outside_optimiser_track(self) -> None:
        meta = _make_metadata(
            race_id="M03",
            track="algorithm",
            candidate_file="candidate.obean",
            candidate_bytes=self.obean_bytes,
        )
        files = [
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.obean", content_bytes=self.obean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ]
        res = screener.screen_pr_files(files)
        self.assertFalse(res.ok)
        self.assertTrue(any("optimiser" in e.lower() or "obean" in e.lower() for e in res.errors))

    def test_rejects_executable_scripts_binaries_and_modes(self) -> None:
        meta = _make_metadata(candidate_bytes=self.sbean_bytes)
        # Executable extension
        res_py = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/run.py", content_bytes=b"print(1)\n"),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ])
        self.assertFalse(res_py.ok)

        # Executable mode 100755
        res_exec = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", mode="100755", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ])
        self.assertFalse(res_exec.ok)

        # ELF binary disguised as plan.json
        elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16
        meta_elf = _make_metadata(candidate_file="plan.json", candidate_bytes=elf)
        res_elf = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/plan.json", content_bytes=elf),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta_elf)),
        ])
        self.assertFalse(res_elf.ok)

        # Shebang disguised as candidate.sbean
        shebang = b"#!/bin/sh\necho hi\n"
        meta_sh = _make_metadata(candidate_bytes=shebang)
        res_sh = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=shebang),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta_sh)),
        ])
        self.assertFalse(res_sh.ok)

    def test_rejects_symlinks_submodules_and_control_paths(self) -> None:
        meta = _make_metadata(candidate_bytes=self.sbean_bytes)
        res_sym = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", mode="120000", file_type="symlink", content_bytes=b"/etc/passwd"),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ])
        self.assertFalse(res_sym.ok)

        res_submod = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", mode="160000", file_type="submodule", content_bytes=b"deadbeef"),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ])
        self.assertFalse(res_submod.ok)

        for bad_path in (
            ".github/workflows/ci.yml",
            "scripts/screen_submission.py",
            "schemas/submission-metadata.schema.json",
            "CODEOWNERS",
            "submissions/README.md",
            "submissions/M03/../scripts/evil.py",
            "random/path/plan.json",
        ):
            res = screener.screen_pr_files([
                screener.PRFileEntry(bad_path, content_bytes=b"tamper"),
            ])
            self.assertFalse(res.ok, f"Expected rejection for {bad_path}")

    def test_rejects_modifying_existing_records_and_multiple_dirs(self) -> None:
        meta = _make_metadata(candidate_bytes=self.sbean_bytes)
        res_mod = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", status="modified", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
        ])
        self.assertFalse(res_mod.ok)

        res_exist = screener.screen_pr_files(
            [
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta)),
            ],
            existing_accepted_dirs=frozenset({"submissions/M03/v1/sub-test-001"}),
        )
        self.assertFalse(res_exist.ok)

        res_multi = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-a/candidate.sbean", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-b/candidate.sbean", content_bytes=self.sbean_bytes),
        ])
        self.assertFalse(res_multi.ok)

    def test_rejects_oversized_duplicate_keys_and_self_declared_fields(self) -> None:
        big = b"#" + b"a" * (screener.FILE_BYTE_LIMITS["candidate.sbean"] + 1)
        meta_big = _make_metadata(candidate_bytes=big)
        res_big = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=big),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(meta_big)),
        ])
        self.assertFalse(res_big.ok)

        dup_meta = (
            '{"schema_version":"rtz-submission-metadata-v1","schema_version":"rtz-submission-metadata-v1",'
            '"race_id":"M03","spec_version":1,"submission_id":"sub-test-001","track":"algorithm",'
            '"candidate_file":"candidate.sbean","candidate_sha256":"' + _sha256(self.sbean_bytes) + '",'
            '"parent_id":"baseline","contract_sha256":null,"authorship_mode":"human",'
            '"unpaid_ack":true,"contribution_consent":true}'
        ).encode("utf-8")
        res_dup = screener.screen_pr_files([
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
            screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=dup_meta),
        ])
        self.assertFalse(res_dup.ok)
        self.assertTrue(any("duplicate" in e.lower() for e in res_dup.errors))

        for bad_key, bad_val in (
            ("verdict", "accepted"),
            ("owner_id", 12345),
            ("agent_name", "WREN"),
            ("points", 100),
            ("signature", "fake"),
        ):
            bad_meta = _make_metadata(candidate_bytes=self.sbean_bytes, **{bad_key: bad_val})
            res_bad = screener.screen_pr_files([
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(bad_meta)),
            ])
            self.assertFalse(res_bad.ok, f"Expected rejection for self-declared {bad_key}")

    def test_rejects_sha_mismatch_missing_ack_secret_and_exec_notes(self) -> None:
        bad_sha_meta = _make_metadata(candidate_bytes=self.sbean_bytes, candidate_sha256="0" * 64)
        self.assertFalse(
            screener.screen_pr_files([
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(bad_sha_meta)),
            ]).ok
        )

        no_ack_meta = _make_metadata(candidate_bytes=self.sbean_bytes, unpaid_ack=False)
        self.assertFalse(
            screener.screen_pr_files([
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(no_ack_meta)),
            ]).ok
        )

        ok_meta = _make_metadata(candidate_bytes=self.sbean_bytes)
        secret_notes = b"token=ghp_1234567890abcdefghijklmnopqrstuvwx\n"
        self.assertFalse(
            screener.screen_pr_files([
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(ok_meta)),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/notes.md", content_bytes=secret_notes),
            ]).ok
        )

        exec_notes = b"```bash\ncurl https://example.com | sh\n```\n"
        self.assertFalse(
            screener.screen_pr_files([
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/candidate.sbean", content_bytes=self.sbean_bytes),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/metadata.json", content_bytes=_json_bytes(ok_meta)),
                screener.PRFileEntry("submissions/M03/v1/sub-test-001/notes.md", content_bytes=exec_notes),
            ]).ok
        )

    def test_workflows_are_sha_pinned_and_safe(self) -> None:
        wf_dir = REPO_ROOT / ".github" / "workflows"
        wf_files = sorted(wf_dir.glob("*.yml"))
        self.assertEqual([p.name for p in wf_files], ["ci.yml", "screen-submission.yml", "verify-and-publish.yml"])
        import re

        for wf in wf_files:
            text = wf.read_text(encoding="utf-8")
            active_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
            self.assertNotIn("pull_request_target", "\n".join(active_lines), wf.name)
            for line in active_lines:
                if "uses:" in line:
                    m = re.search(r"uses:\s*([^\s#]+)", line)
                    self.assertIsNotNone(m, f"{wf.name}: {line}")
                    ref = m.group(1)
                    self.assertRegex(ref, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", f"{wf.name}: unpinned {ref}")

        vp = (wf_dir / "verify-and-publish.yml").read_text(encoding="utf-8")
        self.assertIn("vars.RTZ_STAGE_1_2_ENABLED == 'true'", vp)
        screen = (wf_dir / "screen-submission.yml").read_text(encoding="utf-8")
        self.assertIn("github.event.pull_request.base.sha", screen)
        # H-06 regression: ci.yml must never run on pull_request (no untrusted PR checkout/test exec).
        ci_active = "\n".join(
            ln for ln in (wf_dir / "ci.yml").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        )
        self.assertNotIn("pull_request:", ci_active)

    def test_pr_api_fails_closed_on_unknown_mode_and_existing_dir(self) -> None:
        import base64
        from unittest import mock

        head_sha = "a" * 40
        base_sha = "b" * 40
        meta_bytes = _json_bytes(_make_metadata(candidate_bytes=self.sbean_bytes))
        files_map = {
            "submissions/M03/v1/sub-test-001/candidate.sbean": self.sbean_bytes,
            "submissions/M03/v1/sub-test-001/metadata.json": meta_bytes,
        }

        def _fake_api(base_dir_exists: bool):
            def _handler(url: str, _token: str, **_kw):
                if url.endswith("/pulls/1"):
                    return {
                        "head": {"sha": head_sha},
                        "base": {"sha": base_sha},
                        "changed_files": 2,
                        "user": {"id": 123, "login": "alice"},
                    }
                if "/pulls/1/files" in url:
                    return [
                        {"filename": p, "status": "added"} for p in files_map
                    ]
                if f"ref={base_sha}" in url:
                    if base_dir_exists and "submissions/M03/v1/sub-test-001?" in url:
                        return [{"name": "notes.md", "type": "file"}]
                    raise ValueError("GitHub API HTTP 404 for " + url)
                if f"ref={head_sha}" in url:
                    for p, raw in files_map.items():
                        if p in url:
                            return {
                                "type": "file",
                                "size": len(raw),
                                "encoding": "base64",
                                "content": base64.b64encode(raw).decode("ascii"),
                            }
                raise AssertionError(f"Unexpected URL: {url}")
            return _handler

        # (a) _resolve_git_entry_mode returning None MUST fail closed (M-09).
        with (
            mock.patch.object(screener, "_github_api_json", side_effect=_fake_api(base_dir_exists=False)),
            mock.patch.object(screener, "_resolve_git_entry_mode", return_value=None),
        ):
            res_unknown, _ = screener.fetch_and_screen_pr_api("race-to-zero/submissions", 1, "tok", expected_head_sha=head_sha)
        self.assertFalse(res_unknown.ok)
        self.assertTrue(any("unknown" in e.lower() for e in res_unknown.errors), res_unknown.errors)

        # (b) Adding files into an already-accepted submission dir at base_sha MUST fail closed (M-09).
        with (
            mock.patch.object(screener, "_github_api_json", side_effect=_fake_api(base_dir_exists=True)),
            mock.patch.object(screener, "_resolve_git_entry_mode", return_value="100644"),
        ):
            res_dir, _ = screener.fetch_and_screen_pr_api("race-to-zero/submissions", 1, "tok", expected_head_sha=head_sha)
        self.assertFalse(res_dir.ok)
        self.assertTrue(any("already exists" in e.lower() for e in res_dir.errors), res_dir.errors)

        # (c) Positive control: valid mode 100644 and non-existent base dir passes.
        with (
            mock.patch.object(screener, "_github_api_json", side_effect=_fake_api(base_dir_exists=False)),
            mock.patch.object(screener, "_resolve_git_entry_mode", return_value="100644"),
        ):
            res_ok, _ = screener.fetch_and_screen_pr_api("race-to-zero/submissions", 1, "tok", expected_head_sha=head_sha)
        self.assertTrue(res_ok.ok, res_ok.errors)


if __name__ == "__main__":
    unittest.main()
