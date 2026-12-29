# O02-2 (N=32, k=5) Competitive Submission Notes

- **Race**: O02 v1 (`o02-topk-v1`, case `O02-2`, `N=32, k=5`)
- **Work metric**: Exact compare-exchange count
- **Frozen baseline**: 145 compare-exchanges (`extract_max(32, 5)`)
- **Submitted candidate**: 102 compare-exchanges (-43 compare-exchanges, -29.7% vs frozen baseline)
- **Parent**: `baseline`
- **Contract SHA-256**: `090099ca98ce8918d5d3cad9459940a1c18d47886aba6821a996896051ce30b3`

## Decomposition (`TopKCert` DAG, 4 deduplicated nodes)

- `node[0]`: `leaf(4, 4)` (5 comparators, optimal 4-wire sorting leaf)
- `node[1]`: `split_merge(node[0], node[0], k=5)` (8-comparator top-5 merger; total 18)
- `node[2]`: `split_merge(node[1], node[1], k=5)` (10-comparator top-5 merger; total 46)
- `node[3]`: `split_merge(node[2], node[2], k=5)` (10-comparator top-5 merger; total 102)

## Optimality Analysis Within `TopKCert`

Bit-parallel exhaustive BFS (CPU search, `private_development_evidence_non_competitive`) established exact minimum comparator counts for all leaves `1 <= w <= 5, m = w` (`[0, 1, 3, 5, 9]`), proved `L*(6, 5) > 10` (with upper bound 12), and proved exact minimum costs for all sorted-pair mergers `1 <= k1, k2 <= 5, m = min(5, k1 + k2)` (including `M*(4,4,5)=8`, `M*(4,5,5)=M*(5,4,5)=9`, and `M*(5,5,5)=10`). Exact Bellman DP over all valid `TopKCert` trees (`max_leaf_width <= 6`) yields 102 as the global minimum.

## Search & Verification Notes

- **Formal verification**: Independently replayed locally in Lean 4.14.0 (`RaceToZero.O02TopK.checkO02Case_sound`) using only standard axioms (`Classical.choice`, `Quot.sound`, `propext`).
- **Search backend note**: Mode C GPU search (`cuda:0`, NVIDIA GeForce GTX 970, `sm_52`) was attempted first with explicit operator approval, and hit PyTorch CUDA architecture incompatibility (`sm_52` is unsupported by the installed `sm_70..sm_120` build). Discovery fell back to CPU bit-parallel exact BFS and OpenMP simulated annealing (`private_development_evidence_non_competitive`).
- **Notice**: Compare-exchange reduction is a proved reduction in the frozen discrete work metric only. It is NOT a wall-clock latency or GPU speedup claim. Participation is unpaid.
