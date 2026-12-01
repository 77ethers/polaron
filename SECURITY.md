# Security Policy — Polaron (`v0.3-experimental`)

## Experimental Warning

> **DO NOT deploy Polaron standalone in high-stakes production systems yet.**
>
> `Polaron v0.3` is **experimental, research-grade cryptography**. Until it has undergone independent academic cryptanalysis, formal QROM proof review, and third-party side-channel audits, any production or testnet usage **MUST** use the built-in **Hybrid Composite APIs** (`polaron_hybrid_128f_*` or `polaron_hybrid_128s_*`, combining standalone RFC 8032 Ed25519 with Polaron so verification succeeds *if and only if* both signatures verify).

---

## Cryptographic Basis & Honest Attribution

- **Conservative Baseline (`Polaron-128f` / `Polaron-128s`):** Security reduces directly to the hardness of **unstructured Multivariate Quadratic (MQ) systems** over finite fields ($\mathbb{F}_{251}$ and $\mathbb{F}_2$), combined with FIPS-202 (`SHA3-256` / `SHAKE256`), FIPS-197 AES-128 (in `Polaron-128s`), and **VOLE-in-the-Head (VOLEitH)**—the same foundational family as NIST Additional Digital Signature Schemes Round 3 finalist MQOM (NIST IR 8610, May 2026).
- **No Hidden Trapdoor:** Unlike broken Oil-and-Vinegar schemes (e.g., Rainbow), Polaron uses zero algebraic trapdoor structure in its public quadratic maps.
- **No Hidden Periodicity:** Immune to Shor's Quantum Fourier Transform attack.
- **Built-In Non-Separable Hybrid Composites (`SPEC.md` §5):** `polaron_hybrid_128f_*` and `polaron_hybrid_128s_*` derive independent Ed25519 and Polaron sub-seeds from a single 32-byte master seed via domain-separated `SHAKE256`, bind `DOMAIN_LABEL || pk_hybrid || SHA3-256("POLARON-HYBRID-MSG" || msg)` inside **both** component signatures (preventing cross-protocol stripping and key-substitution attacks), and enforce strict canonical RFC 8032 Ed25519 verification (`S < L`, `y < p`, `!(x == 0 && sign == 1)`, exact `[S]B == R + [k]A`) AND Polaron verification.

---

## Side-Channel & Implementation Hardening (`libpolaron` C99)

Implemented in `c/src/ct_verify.h`, `c/src/polaron128f.c`, `c/src/polaron128s.c`, `c/src/polaron_arith.{c,_avx2.c}`, `c/src/aes128.c`, `c/src/gf2_136.c`, `c/src/sha512.c`, `c/src/ed25519.c`, and `c/src/polaron_hybrid.c`:
- **No variable-time division (`% 251`):** All modular arithmetic in `Polaron-128f` uses branchless 64-bit Barrett reduction (`ct_mod251_u32`, machine-verified in Lean 4 across all $2^{32}$ inputs).
- **Zero-cost compiler optimization barriers (`polaron_ct_barrier_u32/u64`):** Prevent aggressive `-O3` LLVM/GCC passes from folding secret bitmasks into conditional moves or loop-unswitching secret witness loops (specifically hardened in `ct_mod251_u32`, `ct_add251`, `ct_sub251`, `get_bit_mask`, `ct_eq_mask32`, and `fe_tobytes`).
- **Zero rejection-sampling timing leaks:** `Polaron-128s` eliminates rejection sampling by mathematical construction ($\mathbb{F}_2$ bit strings), while `Polaron-128f` uses branchless radix-2 **oblivious left-packing compaction (`polaron_compact_lt251_136`, AVX2 + portable C99)** for both the secret witness $\mathbf{s}$ and all 4,250 GGM leaf vectors.
- **Zero secret-dependent lookup tables:** Portable AES-128 uses full-bitsliced 64-bit $\text{GF}(2^8)$ arithmetic (`aes128.c`, zero S-box tables), portable $\text{GF}(2^{136})$ uses branchless `bmul32` carryless multiplication (`gf2_136.c`), Four-Russians tables in `Polaron-128s` operate strictly on **public** crystal rows (`H`, `J`) and public `gamma_k`, and built-in RFC 8032 Ed25519 (`ed25519.c`) uses 10-limb radix-$2^{25.5}$ $\mathbb{F}_p$ arithmetic with a 4-bit full-linear-scan branchless table select (`pt_select16`).
- **Automated Valgrind `ctgrind` taint CI (`make -C c test-ctgrind`):** Marks all secret seeds and hedging randomness as `UNDEFINED` via Valgrind Memcheck and verifies **0 secret-dependent branches, jumps, conditional moves, or secret memory lookups** across both `gcc -O3` and `clang -O3` (SIMD and forced portable C99 paths). All public declassification points (`POLARON_CT_DECLASSIFY`) are audited in `c/src/ct_verify.h` (`ed25519_*`, `polaron128s_keygen_seed`, `polaron_hybrid_128s_keygen_seed`, and all standalone primitives require **zero** declassifications).
- **Automated Welch's t-test (`dudect`) timing CI (`make -C c test-dudect`):** Interleaves randomized Class 0 / Class 1 adversarial inputs using serialized CPU cycle counters (`lfence; rdtsc` / `cntvct_el0`) across 10 percentile crops, paired with a `--selftest` confirming leak detection (`|t| > 2000`).
- **Constant-time verification checks:** Digest comparisons (`ct_memcmp`) and canonical checks (`< 251`, `S < L`, `y < p`) execute in constant time.
- **Explicit zeroization:** Sensitive stack buffers (`s`, derived hybrid sub-seeds, Ed25519 scalars/nonces/window tables, SHA-512 state, AES GGM round keys, GGM tree nodes, `u_trees`, `V_trees`/`V_planes`, oblivious compaction scratch buffers) are scrubbed via volatile `polaron_zeroize()` before returning.
- **Hedged deterministic signing:** `sig_salt` binds both `sk_seed` and fresh `opt_rand`, preventing nonce-reuse disasters under poor RNGs while mitigating fault attacks.

### Cryptanalysis & Verification Milestones
- **Lean 4 Machine Verification (Complete):** [`formal/`](./formal/README.md) machine-checks 20 headline theorems with zero `sorry` and zero `native_decide` (automated CI `PrintAxioms.lean` gate asserting standard axioms `[propext, Classical.choice, Quot.sound]` only), covering exhaustive $2^{32}$ bit-level `ct_mod251_u32` correctness, VOLEitH completeness & exact rational soundness bounds, the Non-Separable Hybrid Combiner theorem, and pure-kernel irreducibility/cardinality proofs for $\mathbb{F}_{251^{17}}$ and $\mathrm{GF}(2^{136})$.
- **Reproducible Security Estimator (Complete):** [`research/security_estimator.py`](./research/security_estimator.py) validates exact NIST Category 1 margins (`Polaron-128f`: 158.7b classical / 137.1b quantum MQ, 133.9b VOLEitH; `Polaron-128s`: 193.7b classical / 118.3b quantum MQ, 134.4b VOLEitH) alongside Category 3/5 candidates.
- **Technical Paper & Formal QROM Proofs (Complete):** [`paper/polaron_eprint.tex`](./paper/polaron_eprint.tex), [`paper/polaron_eprint.pdf`](./paper/polaron_eprint.pdf), and [`paper/POLARON_PAPER.md`](./paper/POLARON_PAPER.md) present formal VOLEitH soundness, QROM EUF-CMA reduction, Non-Separable Hybrid Combiner, and Lean 4 formalization results.
- **Public Cryptanalysis Challenge Suite (Complete):** [`challenges/`](./challenges/README.md) publishes 19 scaled MQ instances across unstructured $\mathbb{F}_{251}$, Pauli $\mathbb{F}_2$, and lifted quasicrystal tracks with reference solvers and a standalone verifier.
- **Next External Milestones:** Independent third-party cryptographic audit, ARM64 (`aarch64`) `ctgrind` / `dudect` hardware CI runners, and IACR ePrint publication.
