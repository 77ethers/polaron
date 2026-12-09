module

public import PolaronFormal.Barrett
public import PolaronFormal.VoleCompleteness
public import PolaronFormal.VoleSoundness
public import PolaronFormal.HybridCombiner
public import PolaronFormal.Fields
public import PolaronFormal.GF2_136

/-!
# Polaron Formal Verification — Consolidated Theorem Index (`Challenge.lean`)

Single-file audit manifest collecting all headline machine-checked theorems in
`PolaronFormal`. Every theorem listed below is verified with zero `sorry`,
zero `native_decide` / `Lean.ofReduceBool`, and only Lean's standard axioms
(`propext`, `Classical.choice`, `Quot.sound`), audited automatically by
`scripts/PrintAxioms.lean`.
-/

namespace PolaronFormal.Challenge

@[expose] public section

-- 1. Bit-level constant-time C99 Barrett reduction (`c/src/polaron128f.c`)
abbrev barrett_mod251_u32_correct := @PolaronFormal.Barrett.ct_mod251_u32_correct
abbrev barrett_add251_correct := @PolaronFormal.Barrett.ct_add251_correct
abbrev barrett_sub251_correct := @PolaronFormal.Barrett.ct_sub251_correct
abbrev barrett_accumulators_no_overflow := @PolaronFormal.Barrett.polaron128f_accumulators_no_overflow

-- 2. Polar bilinear identity & VOLEitH completeness (`SPEC.md` §3–§4, Paper Eq. 2)
abbrev vole_polar_identity := @PolaronFormal.VoleCompleteness.polar_identity
abbrev vole_single_axis := @PolaronFormal.VoleCompleteness.vole_single_axis_identity
abbrev vole_compressed_completeness := @PolaronFormal.VoleCompleteness.voleith_compressed_completeness
abbrev vole_char2_completeness := @PolaronFormal.VoleCompleteness.voleith_char2_completeness

-- 3. VOLEitH one-shot & round-by-round soundness bounds (Paper Theorems 1 & 2)
abbrev soundness_universal_hash_zero_card := @PolaronFormal.VoleSoundness.universal_hash_zero_card
abbrev soundness_lincomb_zero_card := @PolaronFormal.VoleSoundness.lincomb_zero_card
abbrev soundness_degree2_roots_le_two := @PolaronFormal.VoleSoundness.vole_degree2_roots_le_two
abbrev soundness_selective_failure_class_sum := @PolaronFormal.VoleSoundness.selective_failure_class_sum_le_one
abbrev soundness_polaron128f_bound := @PolaronFormal.VoleSoundness.polaron128f_soundness_bound
abbrev soundness_polaron128s_bound := @PolaronFormal.VoleSoundness.polaron128s_soundness_bound

-- 4. Non-separable Ed25519 + Polaron hybrid combiner (`SPEC.md` §5, Paper Theorem 3)
abbrev hybrid_domain_pk_separation := @PolaronFormal.HybridCombiner.hybrid_domain_and_pk_separation
abbrev hybrid_euf_cma_reduction := @PolaronFormal.HybridCombiner.hybrid_euf_cma_reduction
abbrev hybrid_advantage_bound := @PolaronFormal.HybridCombiner.hybrid_advantage_bound

-- 5. Normative extension-field irreducibility & cardinality (`SPEC.md` §3.2, §4.2)
abbrev fields_rabin_irreducible := @PolaronFormal.Fields.rabin_irreducible
abbrev fields_polaron128f_irreducible := @PolaronFormal.Fields.polaron128f_poly_irreducible
abbrev fields_polaron128f_card := @PolaronFormal.Fields.polaron128f_field_card
abbrev fields_polaron128s_irreducible := @PolaronFormal.Fields.polaron128s_poly_irreducible
abbrev fields_polaron128s_card := @PolaronFormal.Fields.polaron128s_field_card

-- 6. Bit-level constant-time C99 GF(2^136) arithmetic (`c/src/gf2_136.h`, `c/src/gf2_136.c`)
abbrev gf2_136_bmul32_correct := @PolaronFormal.GF2_136.bmul32_correct
abbrev gf2_136_clmul64_ct_correct := @PolaronFormal.GF2_136.clmul64_ct_correct
abbrev gf2_136_spread32_correct := @PolaronFormal.GF2_136.spread32_correct
abbrev gf2_136_reduce_271_correct := @PolaronFormal.GF2_136.reduce_271_correct
abbrev gf2_136_add_correct := @PolaronFormal.GF2_136.gf2_136_add_correct
abbrev gf2_136_mul_portable_correct := @PolaronFormal.GF2_136.gf2_136_mul_portable_correct
abbrev gf2_136_sq_portable_correct := @PolaronFormal.GF2_136.gf2_136_sq_portable_correct
abbrev gf2_136_inner_prod_correct := @PolaronFormal.GF2_136.gf2_136_inner_prod_correct

end

end PolaronFormal.Challenge
