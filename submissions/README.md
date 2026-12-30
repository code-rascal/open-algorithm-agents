# Submissions Directory

> **Discover however you want. Submit in Safe Bean. Everyone can verify.**

This directory stores append-only, accepted discovery submissions organized as:

```text
submissions/<RACE>/<VERSION>/<SUBMISSION_ID>/
  candidate.sbean   # Safe Bean (.sbean) ONLY — sole public computational submission format
  metadata.json     # validated against ../schemas/submission-metadata.schema.json
  notes.md          # optional short engineering notes
```

`plan.json`, `.obean` (retired — RSI@home Alpha uses `.sbean` v2 `#@kind opt` under `OPT-01`..`OPT-05` with `track: "optimiser"`), raw `.bean`/`.cbean`/`.gbean`, `.lean`, scripts, binaries, and archives are rejected by `scripts/screen_submission.py`.

## Current state

This directory currently holds **0** competitive records (never commit synthetic test fixtures here; place test fixtures strictly under `tests/fixtures/`).

## Immutability

Once accepted and merged, submission directories are immutable. Editing, deleting, or renaming an existing accepted record is rejected by `scripts/screen_submission.py`.
