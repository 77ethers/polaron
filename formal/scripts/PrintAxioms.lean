import Lean
import PolaronFormal.Challenge

/-!
# Polaron Formal Verification — Automated Axiom Audit (`scripts/PrintAxioms.lean`)

Prints the exact axiom footprint of every headline theorem in `PolaronFormal`
and **fails with a non-zero exit code** if ANY theorem depends on:
- `sorryAx`
- `Lean.ofReduceBool` / `Lean.trustCompiler` (`native_decide`)
- any custom or non-standard axiom outside `{propext, Classical.choice, Quot.sound}`.
-/

#print axioms PolaronFormal.Barrett.ct_mod251_u32_correct
#print axioms PolaronFormal.Barrett.ct_add251_correct
#print axioms PolaronFormal.Barrett.ct_sub251_correct
#print axioms PolaronFormal.Barrett.polaron128f_accumulators_no_overflow

#print axioms PolaronFormal.VoleCompleteness.polar_identity
#print axioms PolaronFormal.VoleCompleteness.vole_single_axis_identity
#print axioms PolaronFormal.VoleCompleteness.voleith_compressed_completeness
#print axioms PolaronFormal.VoleCompleteness.voleith_char2_completeness

#print axioms PolaronFormal.VoleSoundness.universal_hash_zero_card
#print axioms PolaronFormal.VoleSoundness.lincomb_zero_card
#print axioms PolaronFormal.VoleSoundness.vole_degree2_roots_le_two
#print axioms PolaronFormal.VoleSoundness.selective_failure_class_sum_le_one
#print axioms PolaronFormal.VoleSoundness.polaron128f_soundness_bound
#print axioms PolaronFormal.VoleSoundness.polaron128s_soundness_bound

#print axioms PolaronFormal.HybridCombiner.hybrid_domain_and_pk_separation
#print axioms PolaronFormal.HybridCombiner.hybrid_euf_cma_reduction
#print axioms PolaronFormal.HybridCombiner.hybrid_advantage_bound

#print axioms PolaronFormal.Fields.rabin_irreducible
#print axioms PolaronFormal.Fields.polaron128f_poly_irreducible
#print axioms PolaronFormal.Fields.polaron128f_field_card
#print axioms PolaronFormal.Fields.polaron128s_poly_irreducible
#print axioms PolaronFormal.Fields.polaron128s_field_card

#print axioms PolaronFormal.GF2_136.bmul32_correct
#print axioms PolaronFormal.GF2_136.clmul64_ct_correct
#print axioms PolaronFormal.GF2_136.spread32_correct
#print axioms PolaronFormal.GF2_136.reduce_271_correct
#print axioms PolaronFormal.GF2_136.gf2_136_add_correct
#print axioms PolaronFormal.GF2_136.gf2_136_mul_portable_correct
#print axioms PolaronFormal.GF2_136.gf2_136_sq_portable_correct
#print axioms PolaronFormal.GF2_136.gf2_136_inner_prod_correct

open Lean Elab Command in
#eval show CommandElabM Unit from do
  let allowed : Array Name := #[`propext, `Classical.choice, `Quot.sound]
  let targets : Array Name := #[
    `PolaronFormal.Barrett.ct_mod251_u32_correct,
    `PolaronFormal.Barrett.ct_add251_correct,
    `PolaronFormal.Barrett.ct_sub251_correct,
    `PolaronFormal.Barrett.polaron128f_accumulators_no_overflow,
    `PolaronFormal.VoleCompleteness.polar_identity,
    `PolaronFormal.VoleCompleteness.vole_single_axis_identity,
    `PolaronFormal.VoleCompleteness.voleith_compressed_completeness,
    `PolaronFormal.VoleCompleteness.voleith_char2_completeness,
    `PolaronFormal.VoleSoundness.universal_hash_zero_card,
    `PolaronFormal.VoleSoundness.lincomb_zero_card,
    `PolaronFormal.VoleSoundness.vole_degree2_roots_le_two,
    `PolaronFormal.VoleSoundness.selective_failure_class_sum_le_one,
    `PolaronFormal.VoleSoundness.polaron128f_soundness_bound,
    `PolaronFormal.VoleSoundness.polaron128s_soundness_bound,
    `PolaronFormal.HybridCombiner.hybrid_domain_and_pk_separation,
    `PolaronFormal.HybridCombiner.hybrid_euf_cma_reduction,
    `PolaronFormal.HybridCombiner.hybrid_advantage_bound,
    `PolaronFormal.Fields.rabin_irreducible,
    `PolaronFormal.Fields.polaron128f_poly_irreducible,
    `PolaronFormal.Fields.polaron128f_field_card,
    `PolaronFormal.Fields.polaron128s_poly_irreducible,
    `PolaronFormal.Fields.polaron128s_field_card,
    `PolaronFormal.GF2_136.bmul32_correct,
    `PolaronFormal.GF2_136.clmul64_ct_correct,
    `PolaronFormal.GF2_136.spread32_correct,
    `PolaronFormal.GF2_136.reduce_271_correct,
    `PolaronFormal.GF2_136.gf2_136_add_correct,
    `PolaronFormal.GF2_136.gf2_136_mul_portable_correct,
    `PolaronFormal.GF2_136.gf2_136_sq_portable_correct,
    `PolaronFormal.GF2_136.gf2_136_inner_prod_correct
  ]
  for name in targets do
    let axioms ← collectAxioms name
    for ax in axioms do
      if !allowed.contains ax then
        throwError "AUDIT FAILURE: theorem `{name}` depends on forbidden axiom `{ax}`"
  logInfo m!"AXIOM AUDIT PASSED: all {targets.size} headline theorems use only standard axioms {allowed}."
