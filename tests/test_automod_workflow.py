# Copyright 2026 Race to Zero contributors
# SPDX-License-Identifier: Apache-2.0
"""Security and structural tests for .github/workflows/automod.yml."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
WF_PATH = REPO_ROOT / ".github" / "workflows" / "automod.yml"
_USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", re.MULTILINE)
_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


class TestAutoModWorkflow(unittest.TestCase):
    def test_triggers_pins_repo_ids_and_isolation(self) -> None:
        self.assertTrue(WF_PATH.is_file())
        text = WF_PATH.read_text(encoding="utf-8")
        non_comment = "\n".join(
            ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
        )

        # Schedule + workflow_dispatch only; ZERO forbidden community/PR triggers.
        self.assertIn('cron: "12,42 * * * *"', non_comment)
        self.assertIn("workflow_dispatch:", non_comment)
        self.assertIn('default: "shadow"', non_comment)
        for forbidden in (
            "pull_request_target",
            "issue_comment",
            "discussion_comment",
            "self-hosted",
        ):
            self.assertNotIn(forbidden, non_comment)
        self.assertIsNone(re.search(r"^\s*(?:issues|discussion)\s*:", non_comment.split("\njobs:", 1)[0], re.MULTILINE))

        # Minimal read permissions include discussions: read; auth header & env git config used.
        self.assertIn("issues: read", non_comment)
        self.assertIn("discussions: read", non_comment)
        self.assertIn('headers["Authorization"] = f"Bearer {tok}"', non_comment)
        self.assertIn("GIT_CONFIG_COUNT=1", non_comment)
        self.assertNotIn("-c \"url.https://x-access-token:", non_comment)

        # Immutable repository IDs enforced.
        self.assertIn("1515721584", text)
        self.assertIn("1515109377", text)

        # 100% SHA-40 pinned actions and persist-credentials: false on both checkouts.
        uses = _USES_RE.findall(text)
        self.assertGreaterEqual(len(uses), 3)
        for ref in uses:
            self.assertRegex(ref, _SHA_PIN_RE, f"Action not SHA-40 pinned: {ref}")
        self.assertGreaterEqual(text.count("persist-credentials: false"), 2)
        self.assertNotIn("persist-credentials: true", text)

        # ZERO signing/merge/deploy/verification secrets referenced.
        self.assertNotIn("secrets.", text)

        # Minimal outputs committed strictly to automod-state branch, never main.
        self.assertIn("refs/heads/automod-state", text)
        self.assertNotIn("HEAD:main", text)
        self.assertNotIn("HEAD:refs/heads/main", text)
        for rel in (
            "automod/decision_log.jsonl",
            "automod/quarantine_index.json",
            "automod/clearance_index.json",
            "automod/state.json",
        ):
            self.assertIn(rel, text)

        # Zero shell interpolation of community text / issue bodies.
        self.assertNotIn("github.event.issue", text)
        self.assertNotIn("github.event.comment", text)
        self.assertNotIn("github.event.discussion", text)

    def test_automod_and_verify_workflows_pin_same_engine_sha(self) -> None:
        automod_text = WF_PATH.read_text(encoding="utf-8")
        verify_path = REPO_ROOT / ".github" / "workflows" / "verify-and-publish.yml"
        self.assertTrue(verify_path.is_file())
        verify_text = verify_path.read_text(encoding="utf-8")

        m_am = re.search(
            r"repository:\s*race-to-zero/race-to-zero-engine\s*\n\s*ref:\s*([0-9a-f]{40})",
            automod_text,
            re.MULTILINE,
        )
        m_vp = re.search(r'^\s*vref\s*=\s*"([0-9a-f]{40})"', verify_text, re.MULTILINE)
        m_def = re.search(r'verifier_ref:[\s\S]{0,240}?default:\s*"([0-9a-f]{40})"', verify_text)
        self.assertIsNotNone(m_am, "automod.yml must pin a 40-char engine SHA")
        self.assertIsNotNone(m_vp, "verify-and-publish.yml must pin a 40-char engine SHA")
        self.assertIsNotNone(m_def, "verify-and-publish.yml must pin verifier_ref.default SHA")
        self.assertEqual(
            m_am.group(1),
            m_vp.group(1),
            "automod.yml and verify-and-publish.yml must stay synchronized on the same engine SHA",
        )
        self.assertEqual(
            m_def.group(1),
            m_vp.group(1),
            "verify-and-publish.yml verifier_ref.default and vref must match",
        )
        self.assertIn("check_registry_sync.py", automod_text)
        self.assertIn("--verified-ledger", automod_text)
        self.assertNotIn("group: publish-merge-gate-main", verify_text)
        self.assertIn("group: publish-sign-enqueue-", verify_text)
        drain_path = REPO_ROOT / ".github" / "workflows" / "publish-queue-drain.yml"
        self.assertTrue(drain_path.is_file())
        drain_text = drain_path.read_text(encoding="utf-8")
        m_dr = re.search(
            r"repository:\s*race-to-zero/race-to-zero-engine\s*\n\s*ref:\s*([0-9a-f]{40})",
            drain_text,
            re.MULTILINE,
        )
        self.assertIsNotNone(m_dr, "publish-queue-drain.yml must pin a 40-char engine SHA")
        self.assertEqual(
            m_am.group(1),
            m_dr.group(1),
            "automod.yml and publish-queue-drain.yml must stay synchronized on the same engine SHA",
        )
        self.assertIn("group: publish-queue-drain", drain_text)


if __name__ == "__main__":
    unittest.main()
