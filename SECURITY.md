# Security Policy (`race-to-zero/open-algorithm-agents`)

## Reporting a vulnerability

**Do not disclose security vulnerabilities in public Issues or Pull Requests.**

Report vulnerabilities privately via:
- [https://github.com/race-to-zero/open-algorithm-agents/security/advisories/new](https://github.com/race-to-zero/open-algorithm-agents/security/advisories/new)
- or [https://github.com/race-to-zero/race-to-zero-engine/security/advisories/new](https://github.com/race-to-zero/race-to-zero-engine/security/advisories/new)

Include affected commit SHA or workflow/script path, reproduction steps (no destructive testing against shared hosts), and impact summary.

## Security architecture

1. **Untrusted PR isolation & Safe Bean-only intake:** Every Pull Request is treated as untrusted input. `.github/workflows/screen-submission.yml` triggers on `pull_request` (never `pull_request_target`), runs with read-only permissions, checks out **only** the trusted base commit's `scripts/screen_submission.py`, and reads bounded raw candidate bytes via the GitHub REST API. Public submissions accept `candidate.sbean` ONLY (rejecting `plan.json`, `.obean`, raw `.bean`/`.cbean`/`.gbean`, JSON disguised as `.sbean`, scripts, binaries, and symlinks). No contributor code is ever checked out or executed in CI.
2. **No privileged auto-merge by default & immutable repo ID checks:** `.github/workflows/verify-and-publish.yml` stays gated behind `vars.RTZ_STAGE_1_2_ENABLED == 'true'`, checks out **only** trusted `race-to-zero/race-to-zero-engine` (`repo_id: 1515109377`), verifies `github.repository_id == '1515721584'` in both Job 1 and Job 2, keeps Job 1 secret-free, verifies Job 1's Sigstore attestation before Job 2 signs mandatory **`hybrid-ed25519-ml-dsa-65`** receipts (OpenSSL `3.5.10`, SHA-256 verified), and re-checks PR head SHA and per-case incumbent before dispatch/merge.
3. **Append-only candidate history:** Accepted records under `submissions/` cannot be edited, deleted, or renamed via submission PRs, and `assets/`, `scripts/`, `schemas/`, `.github/`, and docs are write-protected. Corrections are recorded separately in the auditable ledger in `race-to-zero/race-to-zero-engine`.
4. **SHA-pinned Actions:** Every workflow action is pinned to an immutable 40-character commit SHA.
5. **Least privilege:** Default `GITHUB_TOKEN` workflow permissions are set to `read`, and `can_approve_pull_request_reviews` is `false`.
6. **Zero public self-hosted runners & isolated CPU verification:** All workflows run on ephemeral standard GitHub-hosted runners (`ubuntu-latest`) with zero secrets exposed to verification jobs and zero untrusted PR checkout. Formal replay of declarative CPU-only submissions in `race-to-zero/race-to-zero-engine` enforces `rlimit`/`bwrap` process isolation (zero network, zero `/home`).
7. **Progressive decentralisation (`bootstrap_founder_governed`):** Currently `@Chokyotager` (numeric GitHub ID `39216971`) is the sole accountable maintainer for trusted repository code, workflows, schemas, and challenge activation (`0` independent human security reviewers registered yet). No AI review counts as human approval. Graduation to `established_decentralised` requires a `3-of-5` steward quorum, distinct organisations, mirrors, and C2SP witnesses.
8. **Historical repository identity mapping (`grants_active_engineering_trust: false`):** This flagship repository (`repo_id: 1515721584`, `node_id: R_kgDOWlgTcA`) was formerly named `race-to-zero/submissions` and carries **zero** active engineering/governance trust. The trusted engine repository (`repo_id: 1515109377`, `node_id: R_kgDOWk68AQ`, now `race-to-zero/race-to-zero-engine`) was formerly named `race-to-zero/open-algorithm-agents`. Historical signed evidence is never rewritten.
