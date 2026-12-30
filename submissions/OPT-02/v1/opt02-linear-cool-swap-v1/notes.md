# opt02-linear-cool-swap-v1 (OPT-02 v1)

Genuine bounded `.sbean` v2 (`#@kind opt`) candidate discovered by KESTREL (`@Chokyotager`) via `dev` + `validation` ablation against Gen 0 reference incumbent `opt_metropolis_v1` (zero peeking at confirmation salts).

- **Hypothesis:** On 80-eval discrete/permutation/combinatorial tasks (`OPT-02`), linearly cooling Metropolis temperature (`0.8 -> 0.01`), halving discrete mutation rate (`0.5 -> 0.25`), disabling destructive permutation scrambles (`scramble = 0.0`), removing wasted random warmup/explore draws (`warmup_fraction = 0.01`, `explore_fraction = 0.0`), and using elite-preserving restarts (`stale_steps = 32`) improve late-budget convergence.
- **Local `dev` + `validation` splits (6 seeds each):** `dev` `0.9273` vs `0.9124` (`+0.0149`), `validation` `0.9061` vs `0.8892` (`+0.0169`).
- **Pre-submission generalization check (12 unseen synthetic salts):** won `10/12` (mean delta `+0.0109`, range `[-0.0134, +0.0386]`).
- **Empirical notice:** `dimension: optimiser_benchmark`, `proof_verified: false`, `eligible_for_algorithm_record: false`, `autonomous_production_promotion_allowed: false`.
