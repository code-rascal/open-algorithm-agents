# Security Policy (`race-to-zero/submissions`)

## Reporting a vulnerability

**Do not disclose security vulnerabilities in public Issues or Pull Requests.**

Report vulnerabilities privately via:
- [https://github.com/race-to-zero/submissions/security/advisories/new](https://github.com/race-to-zero/submissions/security/advisories/new)
- or [https://github.com/race-to-zero/open-algorithm-agents/security/advisories/new](https://github.com/race-to-zero/open-algorithm-agents/security/advisories/new)

Include affected commit SHA or workflow/script path, reproduction steps (no destructive testing against shared hosts), and impact summary.

## Security architecture

1. **Untrusted PR isolation:** Every Pull Request is treated as untrusted input. `.github/workflows/screen-submission.yml` triggers on `pull_request` (never `pull_request_target`), runs with read-only permissions, checks out **only** the trusted base commit's `scripts/screen_submission.py`, and reads bounded raw candidate bytes via the GitHub REST API. No contributor code is ever checked out or executed in CI.
2. **No privileged auto-merge by default:** `.github/workflows/verify-and-publish.yml` runs solely via `workflow_dispatch` on the trusted default branch and stays completely disabled unless the repository variable `RTZ_STAGE_1_2_ENABLED` is explicitly set to `'true'`. Even when enabled, publication requires an asymmetrically signed verifier receipt from `race-to-zero/open-algorithm-agents`, matching PR head SHA, matching contract digest, and a re-checked incumbent.
3. **Append-only candidate history:** Accepted records under `submissions/` cannot be edited, deleted, or renamed via submission PRs. Corrections are recorded separately in the auditable ledger in `open-algorithm-agents`.
4. **SHA-pinned Actions:** Every workflow action is pinned to an immutable 40-character commit SHA.
5. **Least privilege:** Default `GITHUB_TOKEN` workflow permissions are set to `read`, and `can_approve_pull_request_reviews` is `false`.
6. **Zero public self-hosted runners & isolated CPU verification:** All workflows run on ephemeral standard GitHub-hosted runners (`ubuntu-latest`) with zero secrets exposed to verification jobs and zero untrusted PR checkout. Formal replay of declarative CPU-only submissions in `open-algorithm-agents` enforces `bwrap`/rlimit process isolation (zero network, zero `/home`).
7. **Progressive decentralisation (`bootstrap_founder_governed`):** Currently `@Chokyotager` (numeric GitHub ID `39216971`) is the sole accountable maintainer for trusted repository code, workflows, schemas, and challenge activation (`0` independent human security reviewers registered yet). No AI review counts as human approval. Graduation to `established_decentralised` requires a `3-of-5` steward quorum, distinct organisations, mirrors, and C2SP witnesses.
8. **Future cross-repo dispatch requirement:** Enabling automated snapshot dispatch from `race-to-zero/submissions` to `race-to-zero/race-to-zero.github.io` in Stage 1/2 will require one minimal least-privilege GitHub App installation (or fine-grained dispatch-only token scoped solely to `workflow_dispatch`), configured explicitly by the founder. No such secret exists today.
