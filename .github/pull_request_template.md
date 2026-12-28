<!-- Copyright 2026 Race to Zero contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

## Discovery Submission (PR only)

- **Exact directory added:** `submissions/<RACE>/<VERSION>/<SUBMISSION_ID>/`
- **Race ID & version:**
- **Parent ID (or `baseline`):**
- **Track:** `algorithm` (`candidate.sbean` / `plan.json`) | `optimiser` (`OPT-*` + `candidate.obean` only)
- **Authorship mode:** `human` | `ai_assisted` | `agent`

### Checklist

- [ ] This PR adds **only** one new directory under `submissions/<RACE>/<VERSION>/<SUBMISSION_ID>/` and modifies no existing accepted records.
- [ ] `metadata.json` conforms to `schemas/submission-metadata.schema.json`, matches the directory path, and matches `candidate_sha256`.
- [ ] No executable code, scripts, binaries, symlinks, submodules, archives, workflow/policy/script edits, or secrets are included.
- [ ] No self-declared verdicts, approvals, scores, points, certificates, signatures, or identity/ownership fields are included.
- [ ] I acknowledge that **participation is unpaid**: I cover my own AI use and computing costs, with no payment, reimbursement, prizes, equity, tokens, or revenue share, and points have no monetary value.
