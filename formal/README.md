# Polaron Formal Verification (`formal/`)

Machine-checked **Lean 4 + Mathlib** proofs of the core algebraic, cryptographic, finite-field, and constant-time C99 implementation guarantees of **Polaron** (`Polaron-128f`, `Polaron-128s`, and `Ed25519 + Polaron-128{f,s}` Hybrid Composites).

## Verification Standard

Every theorem in `PolaronFormal` adheres to the zero-trust-shortcut bar:
- **Zero `sorry` / `sorryAx`**
- **Zero `native_decide` / `Lean.ofReduceBool` / `Lean.trustCompiler`** — even the degree-17 ($\mathbb{F}_{251}$) and degree-136 ($\mathbb{F}_2$) Rabin irreducibility certificates are verified inside Lean's pure kernel (`rfl`) via proved-sound polynomial evaluators and Base-512 Kronecker uniqueness.
- **Standard axioms only** (`propext`, `Classical.choice`, `Quot.sound`), automatically enforced in CI by [`scripts/PrintAxioms.lean`](./scripts/PrintAxioms.lean).

## Verified Theorems

| Module | Headline Theorems | Specification / Code Target |
|---|---|---|
| [`PolaronFormal/Barrett.lean`](./PolaronFormal/Barrett.lean) | `ct_mod251_u32_correct`, `ct_add251_correct`, `ct_sub251_correct`, `polaron128f_accumulators_no_overflow` | Exact bit-level correctness of `ct_mod251_u32` across all $2^{32}$ `UInt32` inputs, plus `ct_add251`, `ct_sub251`, and no-overflow bounds in [`c/src/polaron128f.c`](../c/src/polaron128f.c) (zero external imports — pure Lean 4 core). |
| [`PolaronFormal/VoleCompleteness.lean`](./PolaronFormal/VoleCompleteness.lean) | `polar_identity`, `vole_single_axis_identity`, `voleith_compressed_completeness`, `voleith_char2_completeness` | Algebraic polar bilinear identity & exact VOLEitH completeness over any commutative ring $R$ and characteristic-2 specialization (`SPEC.md` §3–§4, Paper Lemma 2.2 & Theorem 4.4). |
| [`PolaronFormal/VoleSoundness.lean`](./PolaronFormal/VoleSoundness.lean) | `universal_hash_zero_card`, `lincomb_zero_card`, `vole_degree2_roots_le_two`, `selective_failure_class_sum_le_one`, `polaron128f_soundness_bound`, `polaron128s_soundness_bound` | Universal consistency hash collision ($\le q^{-P}$), exact $|K|^{m-1}$ linear-combination zero count, degree-2 root bound ($\le 2$), selective-failure partition cancellation ($\sum M^{-(\tau - c_a)} \le 1$), and exact rational interactive one-shot (`128f`: 133.64 b, `128s`: `904/2^144` = 134.18 b) and 5-pass RBR bounds (`SPEC.md` §3–§4, Paper Lemmas 4.1–4.3 & Theorem 4.4). |
| [`PolaronFormal/HybridCombiner.lean`](./PolaronFormal/HybridCombiner.lean) | `hybrid_domain_and_pk_separation`, `hybrid_euf_cma_reduction`, `hybrid_advantage_bound` | RFC 9955 weakly non-separable `Ed25519 + Polaron` EUF-CMA reduction, cross-profile/key-substitution transcript separation, and finite-sample-space bound $\Pr[\text{Forge}_{\text{hyb}}] \le \min(\Pr[\text{Forge}_{\text{Ed}}], \Pr[\text{Forge}_{\text{PQ}}]) + \Pr[\text{HashColl}]$ (`SPEC.md` §5, Paper Theorem 4.8). |
| [`PolaronFormal/Fields.lean`](./PolaronFormal/Fields.lean) | `rabin_irreducible`, `polaron128f_poly_irreducible`, `polaron128f_field_card`, `polaron128s_poly_irreducible`, `polaron128s_field_card` | General Rabin Irreducibility Theorem over `ZMod q`; pure-kernel irreducibility and exact cardinality proofs for $K_{128f} = \mathbb{F}_{251}[X]/(X^{17}+X+14)$ ($|K_{128f}| = 251^{17}$) and $K_{128s} = \mathbb{F}_2[X]/(X^{136}+X^5+X^3+X^2+1)$ ($|K_{128s}| = 2^{136}$) (`SPEC.md` §3.2, §4.2). |
| [`PolaronFormal/GF2_136.lean`](./PolaronFormal/GF2_136.lean) | `bmul32_correct`, `clmul64_ct_correct`, `spread32_correct`, `reduce_271_correct`, `gf2_136_add_correct`, `gf2_136_mul_portable_correct`, `gf2_136_sq_portable_correct`, `gf2_136_inner_prod_correct` | Exact bit-level correctness of constant-time C99 `GF(2^136)` arithmetic (`bmul32`, `clmul64_ct`, `spread32`, unconditional 320-bit `reduce_271_portable`, 3-limb Karatsuba `gf2_136_mul_portable`, `gf2_136_sq_portable`, `gf2_136_add`, and deferred-reduction `gf2_136_inner_prod`) in [`c/src/gf2_136.h`](../c/src/gf2_136.h) & [`c/src/gf2_136.c`](../c/src/gf2_136.c) against Mathlib's `AdjoinRoot polaron128s_poly`. |
| [`PolaronFormal/Challenge.lean`](./PolaronFormal/Challenge.lean) | Consolidated theorem index (30 headline theorems) | Single-file audit manifest re-exporting all 30 headline theorems. |

## Build & Verify Locally

Requires [`elan`](https://github.com/leanprover/elan) (pinned toolchain in [`lean-toolchain`](./lean-toolchain) and pinned Mathlib in [`lake-manifest.json`](./lake-manifest.json)):

```bash
cd formal
lake exe cache get
lake build
lake env lean scripts/PrintAxioms.lean
```

`scripts/PrintAxioms.lean` prints the exact axiom set of every headline theorem and exits with a non-zero status if any theorem depends on `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, or any axiom outside `{propext, Classical.choice, Quot.sound}`.
