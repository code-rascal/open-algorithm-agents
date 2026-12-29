# O02-1 (N=16, k=3) Competitive Submission Notes

- **Race**: O02 v1 (`o02-topk-v1`, case `O02-1`, `N=16, k=3`)
- **Work metric**: Exact compare-exchange count
- **Frozen baseline**: 42 compare-exchanges (`extract_max(16, 3)`)
- **Submitted candidate**: 35 compare-exchanges (-7 compare-exchanges, -16.7% vs frozen baseline)
- **Parent**: `baseline`
- **Contract SHA-256**: `090099ca98ce8918d5d3cad9459940a1c18d47886aba6821a996896051ce30b3`

## Decomposition (`TopKCert` DAG, 3 deduplicated nodes)

- `node[0]`: `leaf(4, 3)` (5 comparators, optimal 4-wire sorting leaf)
- `node[1]`: `split_merge(node[0], node[0], k=3)` (5-comparator pruned top-3 merger; total 15)
- `node[2]`: `split_merge(node[1], node[1], k=3)` (5-comparator pruned top-3 merger; total 35)

## Optimality Analysis Within `TopKCert`

Bit-parallel exhaustive BFS (CPU search, `private_development_evidence_non_competitive`) established exact minimum comparator counts for every leaf `1 <= w <= 6, m = min(3, w)` (`[0, 1, 3, 5, 8, 10]`) and every sorted-pair merger `1 <= k1, k2 <= 3, m = min(3, k1 + k2)` (`M*(1,1,2)=1, M*(1,2,3)=M*(2,1,3)=2, M*(1,3,3)=M*(3,1,3)=3, M*(2,2,3)=3, M*(2,3,3)=M*(3,2,3)=4, M*(3,3,3)=5`). Exact Bellman DP over all valid `TopKCert` trees (`max_leaf_width <= 6`) yields 35 as the global minimum.

## Search & Verification Notes

- **Formal verification**: Independently replayed locally in Lean 4.14.0 (`RaceToZero.O02TopK.checkO02Case_sound`) using only standard axioms (`Classical.choice`, `Quot.sound`, `propext`).
- **Search backend note**: Mode C GPU search (`cuda:0`, NVIDIA GeForce GTX 970, `sm_52`) was attempted first with explicit operator approval, and hit PyTorch CUDA architecture incompatibility (`sm_52` is unsupported by the installed `sm_70..sm_120` build). Discovery fell back to CPU bit-parallel exact BFS and OpenMP simulated annealing (`private_development_evidence_non_competitive`).
- **Notice**: Compare-exchange reduction is a proved reduction in the frozen discrete work metric only. It is NOT a wall-clock latency or GPU speedup claim. Participation is unpaid.
