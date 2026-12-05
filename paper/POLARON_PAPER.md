# Polaron: Conservative Non-Lattice Post-Quantum Signatures from Unstructured MQ + VOLE-in-the-Head with Verified Constant-Time C99 and Pure-Kernel Lean 4 Proofs

> **Full Technical Manuscript (`v0.4`, December 2026, 32 pages).** Author: **Ekansh Srivastva** (Independent Researcher, `ekansh@duck.com`). Self-contained LaTeX ePrint source in [`polaron_eprint.tex`](./polaron_eprint.tex), compiled 32-page PDF in [`polaron_eprint.pdf`](./polaron_eprint.pdf), BibTeX bibliography in [`references.bib`](./references.bib).

---

## Abstract

**Polaron** is a family of trapdoor-free, non-lattice post-quantum digital signatures instantiated over unstructured Multivariate Quadratic (MQ) one-way functions compiled via **5-pass VOLE-in-the-Head (VOLEitH)** (same foundational family as NIST Additional Digital Signature Schemes Round 3 finalists MQOM and FAEST, NIST IR 8610), with an open research track studying aperiodic quasicrystal coupling tensors. Polaron specifies two conservative NIST Category 1 profiles: **`Polaron-128f`** ($\mathbb{F}_{251}$, `88 B PK`, `4,363 B Sig`, pure FIPS-202 with per-signature salted GGM trees and strictly nonzero evaluation points $p \in \mathbb{F}_{251}^*$) and **`Polaron-128s`** (Pauli $\mathbb{F}_2$ / $\text{GF}(2^{136})$, `64 B PK`, `3,955 B Sig`, axis-packed streaming AES-128-CTR and fixed-key AES-128 MMO PRG). It also specifies RFC 9955 weakly non-separable (WNS), public-key-bound **`Ed25519 + Polaron`** hybrid composites (`96–120 B PK`, `4,019–4,427 B Sig`).

The full 32-page manuscript [`polaron_eprint.pdf`](./polaron_eprint.pdf) is completely self-contained: complete normative `KeyGen`/`Sign`/`Verify` specifications (Algorithms 1–7); full interactive one-shot, 5-pass Round-by-Round (RBR), classical ROM, and QROM EUF-CMA proofs; RFC 9955 WNS hybrid combiner proof; explicit classical and quantum security cost formulas across NIST Categories 1, 3, and 5 ([`../research/security_estimator.py`](../research/security_estimator.py)); **30 machine-checked Lean 4 + Mathlib theorems** verified in CI with zero `sorry` and zero `native_decide` ([`../formal/`](../formal/README.md)) plus an explicit TCB analysis; constant-time C99 + SIMD engineering (`polaron_compact_lt251_136`, Valgrind `ctgrind` `0 errors / 0 contexts` across GCC and Clang, declassification audit, and 12-case `dudect` $\max|t| \le 2.76$); and exact mathematical definitions and cryptanalysis of four crystal tensor families ([`../research/quasicrystal.py`](../research/quasicrystal.py)).

---

## 1. Mathematical Foundation & Parameter Summary

For site charge vector $\mathbf{s} \in \mathbb{F}_q^n$, the directional conductivity operator along axis $k \in \{0, \dots, m-1\}$ is:

$$G_k(\mathbf{s}) = \sum_{i=0}^{n-1} H_{k,i} s_i + \sum_{0 \le i \le j < n} J_{k,(i,j)} s_i s_j \in \mathbb{F}_q$$

with bilinear polar form $B(\mathbf{x}, \mathbf{y}) = Q(\mathbf{x} + \mathbf{y}) - Q(\mathbf{x}) - Q(\mathbf{y})$. Over an extension field $\mathbb{K} / \mathbb{F}_q$, any VOLE correlation $\mathbf{Q} = \mathbf{V} + \Delta \mathbf{s} \in \mathbb{K}^n$ satisfies:

$$Q_k(\mathbf{Q}) + \Delta\, H_k \mathbf{Q} - \Delta^2 v_k = Q_k(\mathbf{V}) + \Delta \bigl(B_k(\mathbf{V}, \mathbf{s}) + H_k \mathbf{V}\bigr) + \Delta^2 \bigl(G_k(\mathbf{s}) - v_k\bigr).$$

### Concrete Security & Size Table (`research/security_estimator.py`)

| Profile | Cat | Field | $n = m$ | $\tau$ | SK | PK | Sig | 1-Shot Soundness | 5-Pass RBR ($\epsilon_1 / \epsilon_2$) | Min MQ (Cl / Q) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`Polaron-128f`** | L1 | $\mathbb{F}_{251}$ | 56 | 17 | 32 B | **88 B** | **4,363 B** | **133.6 b** | 131.4 / 134.4 b | **158.7 / 137.1 b** |
| **`Polaron-128s`** | L1 | $\mathbb{F}_2$ | 256 | 17 | 32 B | **64 B** | **3,955 B** | **134.2 b** | 131.9 / 135.0 b | **193.7 / 118.3 b** |
| **`Ed25519 + Polaron-128f`** | L1 | Ed + $\mathbb{F}_{251}$ | 56 | 17 | 32 B | **120 B** | **4,427 B** | Ed + 133.6 b | Ed + 131.4 b | $\ge$128 / 137.1 b |
| **`Ed25519 + Polaron-128s`** | L1 | Ed + $\mathbb{F}_2$ | 256 | 17 | 32 B | **96 B** | **4,019 B** | Ed + 134.2 b | Ed + 131.9 b | $\ge$128 / 118.3 b |
| `Polaron-192f` (cand.) | L3 | $\mathbb{F}_{251}$ | 80 | 25 | 48 B | 128 B | 9,419 B | 197.2 b | 194.6 / 198.1 b | 220.8 / 187.5 b |
| `Polaron-192s` (cand.) | L3 | $\mathbb{F}_2$ | 320 | 25 | 48 B | 88 B | 8,419 B | 197.9 b | 195.3 / 199.0 b | 238.8 / 147.8 b |
| `Polaron-256f` (cand.) | L5 | $\mathbb{F}_{251}$ | 104 | 33 | 64 B | 168 B | 16,395 B | 260.6 b | 257.9 / 261.9 b | 279.9 / 238.2 b |
| `Polaron-256s` (cand.) | L5 | $\mathbb{F}_2$ | 416 | 33 | 64 B | 116 B | 14,679 B | 261.7 b | 258.9 / 263.0 b | 306.2 / 192.2 b |

---

## 2. Formal Security Theorems (Interactive, ROM, QROM & Hybrid Combiner)

### Theorem 4.4: 5-Pass VOLEitH Completeness, Soundness, RBR Soundness & HVZK
In the idealized commitment model, the 5-pass interactive Polaron VOLEitH proof for $\mathcal{R} = \{((H, J, \mathbf{v}), \mathbf{s}) : G(\mathbf{s}) = \mathbf{v}\}$ has perfect completeness, computational HVZK simulatability, interactive one-shot soundness error bounded by:

$$\epsilon_{\text{1-shot}} \le \frac{\binom{\tau}{2}}{q^{\text{PAD}}} + \frac{1}{|\mathbb{K}|} + \frac{2}{M^\tau}$$

giving $\epsilon_{\text{1-shot}} < 2^{-133.63}$ (`Polaron-128f`, 133.64 bits) and $\epsilon_{\text{1-shot}} = 904 / 2^{144} < 2^{-134.17}$ (`Polaron-128s`, 134.18 bits), and $(\epsilon_1, \epsilon_2)$-round-by-round (RBR) soundness with:

$$\epsilon_1 = \frac{\binom{\tau}{2}}{q^{\text{PAD}}} + \frac{\tau}{|\mathbb{K}|}, \qquad \epsilon_2 = \frac{2}{M^\tau}$$

giving $(\epsilon_1, \epsilon_2) < (2^{-131.38}, 2^{-134.41})$ for `Polaron-128f` and $(4488 / 2^{144}, 2^{-135}) < (2^{-131.86}, 2^{-135})$ for `Polaron-128s`.

### Theorem 4.5: Non-Interactive EUF-CMA Security in ROM and QROM
Via salted signing-oracle elimination, straight-line online extraction (Don–Fehr–Majenz–Schaffner EUROCRYPT 2022), and multi-round QROM Fiat–Shamir soundness (Don–Fehr–Majenz CRYPTO 2020; Baum et al. CRYPTO 2023), classical split-forging (Kales–Zaverucha CANS 2020) requires $> 2^{131.3}$ hash queries and quantum Grover grinding requires $\Omega(\min(\epsilon_1, \epsilon_2)^{-1/2}) \ge 2^{65.7}$ quantum oracle queries, exceeding NIST Category 1's $2^{64}$ AES-128 Grover query benchmark.

### Theorem 4.8: RFC 9955 Weakly Non-Separable Hybrid Combiner Security
For `Ed25519 + Polaron-128f/s`, binding $M' = \text{DOM}_X \parallel \text{pk}_{\text{ed}} \parallel \text{pk}_{\text{pq}} \parallel \text{SHA3-256}(\texttt{"POLARON-HYBRID-MSG"} \parallel M)$ inside both component signatures achieves:

$$\text{Adv}^{\text{EUF-CMA}}_{\text{Hybrid}}(\mathcal{A}) \le \min\!\bigl(\text{Adv}^{\text{EUF-CMA}}_{\text{Ed25519}}(\mathcal{B}_1),\; \text{Adv}^{\text{EUF-CMA}}_{\text{Polaron}}(\mathcal{B}_2)\bigr) + \text{Adv}^{\text{CR}}_{\text{SHA3-256}}(\mathcal{B}_3) + \text{Adv}^{\text{PRF}}_{\text{SHAKE256}}(\mathcal{B}_4).$$

---

## 3. Constant-Time Engineering & Side-Channel Findings

- **Compiler-Introduced Leaks Caught & Fixed:** Valgrind `ctgrind` caught LLVM `-O3` emitting secret-dependent `cmov` instructions in `ct_mod251_u32` and `fe_tobytes`, and loop-unswitching `get_bit_mask` in `Polaron-128s`. Zero-cost inline assembly barriers (`polaron_ct_barrier_u32/u64`) eliminated all leaks (`0 errors / 0 contexts` across `gcc 13.3 -O3` and `clang 18.1 -O3`, both SIMD and portable).
- **Oblivious Compaction:** 8-stage branchless radix-2 left-packing (`polaron_compact_lt251_136`, Algorithm 8) removed rejection-sampling branches in `Polaron-128f`, with exact binomial overflow tail probabilities $2^{-332.9}$ ($\mathbf{s}$) and $2^{-141.9}$/leaf ($\mathbf{r}_{j,\ell}$).
- **Statistical Timing (`dudect`):** All 12 primitive and full-scheme checks pass on Intel Xeon @ 2.30 GHz with $\max|t| \le 2.76$ (positive leak control `--selftest`: $|t| = 12{,}342.03$).
- **Reproducible Benchmarks (Xeon @ 2.30 GHz, `clang 18.1 -O3` SIMD):** `Polaron-128s` `0.57 ms` KeyGen / `3.36 ms` Sign / `2.59 ms` Verify; `Polaron-128f` `1.07 ms` KeyGen / `8.00 ms` Sign / `4.97 ms` Verify.

---

## 4. Machine-Checked Formal Verification in Lean 4 (`formal/`)

All **30 headline theorems** in [`../formal/PolaronFormal/`](../formal/README.md) compile under Lean 4 (`v4.36.0`) + Mathlib with **0 errors, 0 warnings, 0 `sorry`, and 0 `native_decide`**, enforced on every CI run by [`../formal/scripts/PrintAxioms.lean`](../formal/scripts/PrintAxioms.lean) (`Lean.collectAxioms` asserts strictly `[propext, Classical.choice, Quot.sound]`):

| Module | Theorems | Machine-Checked Results |
|---|---:|---|
| `Barrett.lean` | 4 | Exact bit-level correctness of `ct_mod251_u32` across all $2^{32}$ `UInt32` inputs, `ct_add251`, `ct_sub251`, and accumulator no-overflow bounds (pure Lean 4 core, zero external imports). |
| `VoleCompleteness.lean` | 4 | Polar bilinear identity and VOLEitH completeness over any `CommRing R` plus `CharP R 2` XOR specialization. |
| `VoleSoundness.lean` | 6 | Universal consistency hash collision (`universal_hash_zero_card`), exact $|K|^{m-1}$ linear-combination zero count, degree-2 root bound ($\le 2$), selective-failure partition cancellation (`selective_failure_class_sum_le_one`), and exact $\mathbb{Q}$ one-shot and 5-pass RBR bounds. |
| `HybridCombiner.lean` | 3 | Domain/PK transcript separation, exact EUF-CMA reduction, and $\Pr[\text{Forge}_{\text{hyb}}] \le \min(\Pr[\text{Forge}_{\text{Ed}}], \Pr[\text{Forge}_{\text{PQ}}]) + \Pr[\text{HashColl}]$. |
| `Fields.lean` | 5 | General Rabin Irreducibility Theorem over `ZMod q` plus pure-kernel irreducibility and cardinality proofs for $X^{17}+X+14 \in \mathbb{F}_{251}[X]$ ($251^{17}$) and $X^{136}+X^5+X^3+X^2+1 \in \mathbb{F}_2[X]$ ($2^{136}$) via single-pass `List Bool` Frobenius checkpoints and Base-512 Kronecker uniqueness. |
| `GF2_136.lean` | 8 | Bit-exact ring homomorphism from all 8 portable C99 `UInt32`/`UInt64` carryless $\text{GF}(2^{136})$ routines (`bmul32`, `clmul64_ct`, `spread32`, unconditional 320-bit `reduce_271`, `add`, `mul_portable`, `sq_portable`, `inner_prod`) to Mathlib's `AdjoinRoot(P)` with canonical `hi < 256`. |

---

## 5. Empirical Cryptanalysis of Aperiodic Quasicrystal Tensors

From [`../research/quasicrystal.py`](../research/quasicrystal.py):

| Crystal Family | $\mathbb{F}_{251}$ PAPR | $\mathbb{F}_{251}$ MinRank (/16) | $\mathbb{F}_{251}$ Mac ($D=3, n=5$) | $\mathbb{F}_2$ PAPR | $\mathbb{F}_2$ MinRank (/24) | $\mathbb{F}_2$ Mac ($D=3, n=8$) |
|---|---:|---:|---:|---:|---:|---:|
| `unstructured` (production) | 4.37 | 16 / 16 | 30 / 30 | 6.89 | 22 / 24 | 72 / 72 |
| `periodic_circulant` | 6.44 | 15 / 16 | 30 / 30 | **12.02** | 18 / 24 | **66 / 72** |
| `quasicrystal_linear` | 4.32 | **3 / 16** | 30 / 30 | 4.47 | **6 / 24** | 72 / 72 |
| `quasicrystal_lifted` | 6.24 | 15 / 16 | 30 / 30 | 4.09 | 22 / 24 | 72 / 72 |

**Conclusion:** Periodic crystals leak via Bragg peaks and Macaulay syzygy drops (`66/72`), and raw linear cut-and-project quasicrystals suffer catastrophic MinRank collapse (`3/16` and `6/24`). Adding a local 3-round ARX defect lift (`quasicrystal_lifted`) restores full rank and semi-regular Macaulay behavior; conservative production profiles (`Polaron-128f/s`) retain full unstructured XOF/AES-CTR expansion while lifted quasicrystals are published as open cryptanalysis targets in [`../challenges/`](../challenges/README.md).
