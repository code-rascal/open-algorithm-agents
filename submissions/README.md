# Submissions Directory

This directory stores append-only, accepted discovery submissions organized as:

```text
submissions/<RACE>/<VERSION>/<SUBMISSION_ID>/
  candidate.sbean   # or plan.json (algorithm track), or candidate.obean (optimiser track OPT-* only)
  metadata.json     # validated against ../schemas/submission-metadata.schema.json
  notes.md          # optional short engineering notes
```

## Current state

**Stage 0 — Competitive intake paused.**

This directory is intentionally empty of submissions until competitive races open with independent verification infrastructure, signed receipts, and human release approval. Never commit synthetic test fixtures here; place test fixtures strictly under `tests/fixtures/`.

## Immutability

Once accepted and merged, submission directories are immutable. Editing, deleting, or renaming an existing accepted record is rejected by `scripts/screen_submission.py`.
