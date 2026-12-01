# Polaron Public Cryptanalysis Challenge Suite

Scaled-down Multivariate Quadratic (MQ) crystal instances inviting independent academic cryptanalysis across three tracks:

1. **Track A (`F251-unstructured`):** Scaled `Polaron-128f` crystals over $\mathbb{F}_{251}$ (`SPEC.md` §3.3 `SHAKE256` expansion). Full production target: $n = m = 56$.
2. **Track B (`F2-pauli-unstructured`):** Scaled `Polaron-128s` Pauli crystals over $\mathbb{F}_2$. Full production target: $n = m = 256$.
3. **Track C (`Quasicrystal-lifted`):** Nonlinearly lifted Fibonacci cut-and-project aperiodic quasicrystal coupling tensors (`research/quasicrystal.py`) — explicitly testing whether any algebraic, MinRank, or structural attack distinguishes or outperforms generic MQ solvers on lifted quasicrystal tensors!

> **Note on Reproducibility vs. Live Bounties:** The instances in [`challenges.json`](./challenges.json) are deterministic benchmark fixtures reproducible via [`generate_challenges.py`](./generate_challenges.py) so academic solvers and CI can verify exact parity. For future live cash bounties, fresh challenge instances will be generated from a one-time air-gapped entropy seed whose preimage is immediately destroyed.

---

## Challenge Table

| Challenge ID | Track | Tier | Field | $n = m$ | Est. Classical | Est. Quantum |
|---|---|---|---:|---:|---:|---:|
| `POLARON-F251-N3` | F251-unstructured | Tier-0 (Warm-Up) | $\mathbb{F}_{251}$ | 3 | 23.9b | 12.0b |
| `POLARON-F251-N4` | F251-unstructured | Tier-0 (Warm-Up) | $\mathbb{F}_{251}$ | 4 | 31.9b | 15.9b |
| `POLARON-F251-N8` | F251-unstructured | Tier-1 (Laptop) | $\mathbb{F}_{251}$ | 8 | 34.2b | 30.2b |
| `POLARON-F251-N12` | F251-unstructured | Tier-1 (Laptop) | $\mathbb{F}_{251}$ | 12 | 44.9b | 40.7b |
| `POLARON-F251-N16` | F251-unstructured | Tier-2 (Cluster) | $\mathbb{F}_{251}$ | 16 | 55.6b | 48.1b |
| `POLARON-F251-N24` | F251-unstructured | Tier-2 (Cluster) | $\mathbb{F}_{251}$ | 24 | 77.2b | 66.1b |
| `POLARON-F251-N32` | F251-unstructured | Tier-3 (Frontier) | $\mathbb{F}_{251}$ | 32 | 98.9b | 85.5b |
| `POLARON-F2-N8` | F2-pauli-unstructured | Tier-0 (Warm-Up) | $\mathbb{F}_2$ | 8 | 6.3b | 3.7b |
| `POLARON-F2-N14` | F2-pauli-unstructured | Tier-0 (Warm-Up) | $\mathbb{F}_2$ | 14 | 11.1b | 6.5b |
| `POLARON-F2-N24` | F2-pauli-unstructured | Tier-1 (Laptop) | $\mathbb{F}_2$ | 24 | 19.0b | 11.1b |
| `POLARON-F2-N36` | F2-pauli-unstructured | Tier-1 (Laptop) | $\mathbb{F}_2$ | 36 | 28.5b | 16.6b |
| `POLARON-F2-N48` | F2-pauli-unstructured | Tier-2 (Cluster) | $\mathbb{F}_2$ | 48 | 38.0b | 22.2b |
| `POLARON-F2-N64` | F2-pauli-unstructured | Tier-2 (Cluster) | $\mathbb{F}_2$ | 64 | 50.7b | 29.6b |
| `POLARON-F2-N80` | F2-pauli-unstructured | Tier-3 (Frontier) | $\mathbb{F}_2$ | 80 | 63.4b | 37.0b |
| `POLARON-QC-F251-N8` | Quasicrystal-lifted | Tier-1 (Quasicrystal) | $\mathbb{F}_{251}$ | 8 | 34.2b | 30.2b |
| `POLARON-QC-F251-N16` | Quasicrystal-lifted | Tier-2 (Quasicrystal) | $\mathbb{F}_{251}$ | 16 | 55.6b | 48.1b |
| `POLARON-QC-F2-N24` | Quasicrystal-lifted | Tier-1 (Quasicrystal) | $\mathbb{F}_2$ | 24 | 19.0b | 11.1b |
| `POLARON-QC-F2-N48` | Quasicrystal-lifted | Tier-2 (Quasicrystal) | $\mathbb{F}_2$ | 48 | 38.0b | 22.2b |
| `POLARON-QC-F2-N64` | Quasicrystal-lifted | Tier-3 (Quasicrystal) | $\mathbb{F}_2$ | 64 | 50.7b | 29.6b |

---

## Quickstart: Run Baseline Solvers & Verify Solutions

```bash
# Run reference Tier-0 solvers (Gray-code F_2 search & Hybrid Degree-3 Macaulay XL over F_251)
python3 challenges/baseline_solvers.py

# Verify any candidate witness s (in hex) against G(s) == v
python3 challenges/verify_solution.py POLARON-F251-N3 8d3007
python3 challenges/verify_solution.py POLARON-F2-N14 b83c

# Verify deterministic reproducibility of challenges.json
python3 challenges/generate_challenges.py --check
```
