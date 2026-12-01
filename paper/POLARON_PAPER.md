# Polaron: Non-Lattice Post-Quantum Signatures from Unstructured MQ + VOLE-in-the-Head with Verified Constant-Time C99 and Pure-Kernel Lean 4 Proofs

> **Technical Manuscript (`v0.3`, December 2026).** Author: **Ekansh Srivastva** (Independent Researcher, `ekansh@duck.com`). LaTeX ePrint source in [`polaron_eprint.tex`](./polaron_eprint.tex), compiled PDF in [`polaron_eprint.pdf`](./polaron_eprint.pdf), BibTeX bibliography in [`references.bib`](./references.bib).

---

## Abstract

**Polaron** is a family of trapdoor-free, non-lattice post-quantum digital signatures instantiated over unstructured Multivariate Quadratic (MQ) one-way functions compiled via **VOLE-in-the-Head (VOLEitH)** (same foundational family as NIST Additional Digital Signature Schemes Round 3 finalist MQOM, NIST IR 8610), with an open research track studying aperiodic quasicrystal coupling tensors. Polaron specifies two conservative NIST Category 1 profiles: **`Polaron-128f`** ($\mathbb{F}_{251}$, `88 B PK`, `4,363 B Sig`, pure FIPS-202) and **`Polaron-128s`** (Pauli $\mathbb{F}_2$ / $\text{GF}(2^{136})$, `64 B PK`, `3,955 B Sig`, fixed-key AES-128 MMO PRG). It also defines built-in non-separable **`Ed25519 + Polaron`** hybrid composites (`96–120 B PK`, `4,019–4,427 B Sig`).

We provide formal EUF-CMA security reductions in the **ROM** and **QROM**, a **Non-Separable Hybrid Combiner Theorem**, reproducible classical and quantum security estimates across NIST Categories 1, 3, and 5 ([`../research/security_estimator.py`](../research/security_estimator.py)), **20 machine-checked Lean 4 + Mathlib theorems** verified in CI with zero `sorry` and zero `native_decide` ([`../formal/`](../formal/README.md)), verified zero-leak constant-time C99 + SIMD engineering (`ctgrind` `0 errors / 0 contexts` and `dudect` $\max|t| \le 2.59$), and an empirical spectral/MinRank/Macaulay cryptanalysis of **aperiodic quasicrystal coupling tensors** ([`../research/quasicrystal.py`](../research/quasicrystal.py)).

---

## 1. Mathematical Foundation & Parameter Summary

For site charge vector $\mathbf{s} \in \mathbb{F}_q^n$, the directional conductivity operator along axis $k \in \{0, \dots, m-1\}$ is:

$$G_k(\mathbf{s}) = \sum_{i=0}^{n-1} H_{k,i} s_i + \sum_{0 \le i \le j < n} J_{k,(i,j)} s_i s_j \in \mathbb{F}_q$$

with bilinear polar form $B(\mathbf{x}, \mathbf{y}) = G(\mathbf{x} + \mathbf{y}) - G(\mathbf{x}) - G(\mathbf{y})$. Over an extension field $\mathbb{K} / \mathbb{F}_q$, any VOLE correlation $\mathbf{Q} = \mathbf{V} + \Delta \mathbf{s} \in \mathbb{K}^n$ satisfies:

$$Q_k(\mathbf{Q}) + \Delta\, H_k \mathbf{Q} - \Delta^2 v_k = Q_k(\mathbf{V}) + \Delta \bigl(B_k(\mathbf{V}, \mathbf{s}) + H_k \mathbf{V}\bigr) + \Delta^2 \bigl(G_k(\mathbf{s}) - v_k\bigr).$$

### Concrete Security & Size Table (`research/security_estimator.py`)

| Profile | NIST Cat | Field | $n = m$ | $\tau$ | SK | PK | Sig | VOLE Soundness | Min Classical MQ | Min Quantum MQ |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`Polaron-128f`** | L1 | $\mathbb{F}_{251}$ | 56 | 17 | 32 B | **88 B** | **4,363 B** | **133.9 bits** | **158.7 b** | **137.1 b** |
| **`Polaron-128s`** | L1 | $\mathbb{F}_2$ | 256 | 17 | 32 B | **64 B** | **3,955 B** | **134.4 bits** | **193.7 b** | **118.3 b** |
| **`Ed25519 + Polaron-128f`** | L1 | Ed + $\mathbb{F}_{251}$ | 56 | 17 | 32 B | **120 B** | **4,427 B** | Ed + 133.9 b | $\ge$128 / 158.7 b | **137.1 b** |
| **`Ed25519 + Polaron-128s`** | L1 | Ed + $\mathbb{F}_2$ | 256 | 17 | 32 B | **96 B** | **4,019 B** | Ed + 134.4 b | $\ge$128 / 193.7 b | **118.3 b** |
| `Polaron-192f` (cand.) | L3 | $\mathbb{F}_{251}$ | 80 | 25 | 48 B | 128 B | 9,419 B | 197.6 bits | 220.8 b | 187.5 b |
| `Polaron-192s` (cand.) | L3 | $\mathbb{F}_2$ | 320 | 25 | 48 B | 88 B | 8,419 B | 198.4 bits | 238.8 b | 147.8 b |
| `Polaron-256f` (cand.) | L5 | $\mathbb{F}_{251}$ | 104 | 33 | 64 B | 168 B | 16,395 B | 261.3 bits | 279.9 b | 238.2 b |
| `Polaron-256s` (cand.) | L5 | $\mathbb{F}_2$ | 416 | 33 | 64 B | 116 B | 14,679 B | 262.4 bits | 306.2 b | 192.2 b |

---

## 2. Formal Security Theorems (ROM, QROM & Hybrid Combiner)

### Theorem 1: VOLEitH One-Shot Soundness & HVZK
In the Random Oracle Model, the 5-pass Polaron VOLEitH proof for $\mathcal{R} = \{((H, J, \mathbf{v}), \mathbf{s}) : G(\mathbf{s}) = \mathbf{v}\}$ has perfect completeness, HVZK simulatability (under GGM PRG security and leaf commitment hiding), and one-shot soundness error bounded by:

$$\epsilon_{\text{1-shot}} \le \frac{1}{q^{\text{PAD}}} + \frac{1}{|\mathbb{K}|} + \frac{2}{M^\tau}$$

giving $\epsilon_{\text{1-shot}} < 59 / 2^{139} < 2^{-133.85}$ (`Polaron-128f`, 133.86 bits) and $\epsilon_{\text{1-shot}} = 769 / 2^{144} < 2^{-134}$ (`Polaron-128s`, 134.41 bits).

### Theorem 2: QROM EUF-CMA Reduction
Applying the Don–Fehr–Majenz–Schaffner measure-and-reprogram Fiat–Shamir transform (CRYPTO 2019 / EUROCRYPT 2022) and the VOLEitH QROM security theorem of Baum et al. (CRYPTO 2023), for any QPT adversary making $q_H$ quantum random oracle queries and $q_S$ classical signing queries:

$$\text{Adv}^{\text{EUF-CMA}}_{\text{Polaron}}(\mathcal{A}) \le \text{Adv}^{\text{MQ}}_{q,n,m}(\mathcal{B}) + q_S \cdot \text{Adv}^{\text{HVZK}} + O\!\left(q_H^2 \cdot \epsilon_{\text{1-shot}}\right) + \text{negl}(\lambda).$$

Quantum Grover grinding against the Fiat–Shamir transcript requires $\Omega(\epsilon_{\text{1-shot}}^{-1/2}) \ge 2^{66.9}$ quantum oracle queries, exceeding NIST Category 1's $2^{64}$ AES-128 Grover query benchmark.

### Theorem 3: Non-Separable Hybrid Combiner Security
For `Ed25519 + Polaron-128{f,s}`, binding $M' = \text{DOM}_{30} \parallel \text{pk}_{\text{ed}} \parallel \text{pk}_{\text{pq}} \parallel \text{SHA3-256}(\texttt{"POLARON-HYBRID-MSG"} \parallel M)$ inside both component signatures achieves:

$$\text{Adv}^{\text{EUF-CMA}}_{\text{Hybrid}}(\mathcal{A}) \le \min\!\bigl(\text{Adv}^{\text{SUF-CMA}}_{\text{Ed25519}}(\mathcal{B}_1),\; \text{Adv}^{\text{EUF-CMA}}_{\text{Polaron}}(\mathcal{B}_2)\bigr) + \text{Adv}^{\text{CR}}_{\text{SHA3-256}}(\mathcal{B}_3) + \text{Adv}^{\text{PRF}}_{\text{SHAKE256}}(\mathcal{B}_4).$$

---

## 3. Constant-Time Engineering & Side-Channel Findings

- **Compiler-Introduced Leaks Caught & Fixed:** Valgrind `ctgrind` caught LLVM `-O3` emitting secret-dependent `cmov` instructions in `ct_mod251_u32` and `fe_tobytes`, and loop-unswitching `get_bit_mask` in `Polaron-128s`. Zero-cost barriers (`polaron_ct_barrier_u32/u64`) eliminated all leaks (`0 errors / 0 contexts` across `gcc -O3` and `clang -O3`, both SIMD and portable).
- **Oblivious Compaction:** Radix-2 left-packing (`polaron_compact_lt251_136`) removed rejection-sampling branches in `Polaron-128f` (`0 vs 30` rejections: `6,625 vs 6,624` cycles, `max|t| <= 2.12`).
- **Statistical Timing (`dudect`):** All 12 primitive and full-scheme checks pass with `max|t| <= 2.59` (`--selftest` `|t| > 2000`).

---

## 4. Machine-Checked Formal Verification in Lean 4 (`formal/`)

All 20 headline theorems in [`../formal/PolaronFormal/`](../formal/README.md) compile under Lean 4 (`v4.36.0`) + Mathlib with **0 errors, 0 warnings, 0 `sorry`, and 0 `native_decide`**, enforced on every CI run by [`../formal/scripts/PrintAxioms.lean`](../formal/scripts/PrintAxioms.lean) (`Lean.collectAxioms` asserts strictly `[propext, Classical.choice, Quot.sound]`):

| Module | Machine-Checked Results |
|---|---|
| `Barrett.lean` | Exact bit-level correctness of `ct_mod251_u32` across all $2^{32}$ `UInt32` inputs, `ct_add251`, `ct_sub251`, and accumulator no-overflow bounds (pure Lean 4 core, zero external imports). |
| `VoleCompleteness.lean` | Polar bilinear identity and VOLEitH completeness over any `CommRing R` plus `CharP R 2` XOR specialization. |
| `VoleSoundness.lean` | Exact $|K|^{m-1}$ linear-combination zero count, degree-2 root bound ($\le 2$), and exact rational union bounds (`128f < 59/2^139`, `128s = 769/2^144 < 1/2^134`). |
| `HybridCombiner.lean` | Domain/PK transcript separation, exact EUF-CMA reduction, and $\Pr[\text{Forge}_{\text{hyb}}] \le \min(\Pr[\text{Forge}_{\text{Ed}}], \Pr[\text{Forge}_{\text{PQ}}]) + \Pr[\text{HashColl}]$. |
| `Fields.lean` | General Rabin Irreducibility Theorem over `ZMod q` plus pure-kernel irreducibility and cardinality proofs for $X^{17}+X+14 \in \mathbb{F}_{251}[X]$ ($251^{17}$) and $X^{136}+X^5+X^3+X^2+1 \in \mathbb{F}_2[X]$ ($2^{136}$) via single-pass `List Bool` Frobenius checkpoints and Base-512 Kronecker uniqueness. |

---

## 5. Empirical Cryptanalysis of Aperiodic Quasicrystal Tensors

From [`../research/quasicrystal.py`](../research/quasicrystal.py):

| Crystal Family | $\mathbb{F}_{251}$ PAPR | $\mathbb{F}_{251}$ MinRank (/16) | $\mathbb{F}_{251}$ Mac ($D=3, n=5$) | $\mathbb{F}_2$ PAPR | $\mathbb{F}_2$ MinRank (/24) | $\mathbb{F}_2$ Mac ($D=3, n=8$) |
|---|---:|---:|---:|---:|---:|---:|
| `unstructured` (production) | 4.37 | 16 / 16 | 30 / 30 | 6.89 | 22 / 24 | 72 / 72 |
| `periodic_circulant` | 6.44 | 15 / 16 | 30 / 30 | **12.02** | 18 / 24 | **66 / 72** |
| `quasicrystal_linear` | 4.32 | **3 / 16** | 30 / 30 | 4.47 | **6 / 24** | 72 / 72 |
| `quasicrystal_lifted` | 6.24 | 15 / 16 | 30 / 30 | 4.09 | 22 / 24 | 72 / 72 |

**Conclusion:** Periodic crystals leak via Bragg peaks and Macaulay syzygy drops (`66/72`), and raw linear cut-and-project quasicrystals suffer catastrophic MinRank collapse (`3/16` and `6/24`). Adding a local nonlinear ARX defect lift (`quasicrystal_lifted`) restores full rank and semi-regular Macaulay behavior; conservative production profiles (`Polaron-128f/s`) retain full unstructured XOF/AES-CTR expansion while lifted quasicrystals are published as open cryptanalysis targets in [`../challenges/`](../challenges/README.md).
