module

public import Mathlib.Algebra.Polynomial.Roots
public import Mathlib.Algebra.Polynomial.Degree.Operations
public import Mathlib.Data.Fintype.Card
public import Mathlib.Data.Fintype.Pi
public import Mathlib.Data.Rat.Defs
import Mathlib.Tactic

/-!
# Machine-Checked VOLEitH One-Shot Soundness Bound (Paper Theorem 1)

Proves:
1. `lincomb_zero_card`: Over any finite field `K`, if a residual vector `r : Fin m → K`
   is nonzero (`∃ k, r k ≠ 0`), then **exactly** `|K|^(m-1)` weight vectors `γ : Fin m → K`
   satisfy `∑ k, γ k * r k = 0` (exact probability `1 / |K|`).
2. `vole_degree2_roots_le_two`: Over any field `K`, if the compressed residual `R_γ ≠ 0`,
   then the degree-2 verification polynomial `R_γ Δ^2 + c1 Δ + c0` has **at most 2**
   solutions `Δ` in any finite challenge domain `S : Finset K`.
3. `polaron128f_soundness_bound` & `polaron128s_soundness_bound`: Exact rational
   union-bound inequalities proving:
     - `Polaron-128f`: `1/251^18 + 1/251^17 + 2/250^17 < 1 / 2^133` (and `< 59 / 2^139`)
     - `Polaron-128s`: `1/2^144 + 1/2^136 + 2/256^17 = 769 / 2^144 < 1 / 2^134`
-/

namespace PolaronFormal.VoleSoundness

open Polynomial

@[expose] public section

/--
**Random Linear Combination Soundness (Exact Counting):**
If a cheating prover's committed witness violates at least one crystal equation
(`∃ k₀, r k₀ ≠ 0`), then the number of challenge weight vectors `γ : Fin m → K`
annihilating the residual (`∑ k, γ k * r k = 0`) is strictly `|K|^(m - 1)`,
giving exact collision probability `1 / |K|`.
-/
theorem lincomb_zero_card {K : Type*} [Field K] [Fintype K] [DecidableEq K]
    {m : ℕ} (r : Fin m → K) (hnonzero : ∃ k₀ : Fin m, r k₀ ≠ 0) :
    (Finset.univ.filter (fun γ : Fin m → K => ∑ k : Fin m, γ k * r k = 0)).card * Fintype.card K
      = Fintype.card (Fin m → K) := by
  rcases hnonzero with ⟨k₀, hk₀⟩
  -- Construct an explicit bijection between `(zeros × K)` and `(Fin m → K)` by shifting γ(k₀).
  let Z := { γ : Fin m → K // ∑ k : Fin m, γ k * r k = 0 }
  let φ : Z × K ≃ (Fin m → K) :=
    { toFun := fun ⟨⟨γ, _⟩, t⟩ => Function.update γ k₀ (γ k₀ + t)
      invFun := fun γ' =>
        let s := ∑ k : Fin m, γ' k * r k
        let t := s * (r k₀)⁻¹
        let γ := Function.update γ' k₀ (γ' k₀ - t)
        have hγ : ∑ k : Fin m, γ k * r k = 0 := by
          have hsplit : ∀ f : Fin m → K,
              (∑ k : Fin m, f k * r k)
                = f k₀ * r k₀ + ∑ k ∈ Finset.univ.erase k₀, f k * r k := fun f => by
            rw [← Finset.add_sum_erase _ _ (Finset.mem_univ k₀)]
          rw [hsplit γ]
          have heq : ∑ k ∈ Finset.univ.erase k₀, γ k * r k
              = ∑ k ∈ Finset.univ.erase k₀, γ' k * r k := by
            refine Finset.sum_congr rfl fun k hk => ?_
            have hne : k ≠ k₀ := Finset.ne_of_mem_erase hk
            simp [γ, Function.update_of_ne hne]
          rw [heq]
          have hbase : ∑ k ∈ Finset.univ.erase k₀, γ' k * r k = s - γ' k₀ * r k₀ := by
            have := hsplit γ'
            dsimp only [s]
            linear_combination -this
          rw [hbase]
          simp only [γ, Function.update_self, t]
          field_simp [hk₀]
          ring
        (⟨γ, hγ⟩, t)
      left_inv := fun ⟨⟨γ, hγ⟩, t⟩ => by
        have hs : ∑ i : Fin m, Function.update γ k₀ (γ k₀ + t) i * r i = t * r k₀ := by
          rw [← Finset.add_sum_erase _ _ (Finset.mem_univ k₀)]
          have heq : ∑ i ∈ Finset.univ.erase k₀, Function.update γ k₀ (γ k₀ + t) i * r i
              = ∑ i ∈ Finset.univ.erase k₀, γ i * r i := by
            refine Finset.sum_congr rfl fun i hi => ?_
            simp [Function.update_of_ne (Finset.ne_of_mem_erase hi)]
          rw [heq]
          have hbase : ∑ i ∈ Finset.univ.erase k₀, γ i * r i = -(γ k₀ * r k₀) := by
            have hsum := Finset.add_sum_erase Finset.univ (fun i => γ i * r i) (Finset.mem_univ k₀)
            rw [hγ] at hsum
            linear_combination hsum
          rw [hbase, Function.update_self]
          ring
        apply Prod.ext
        · apply Subtype.ext
          funext k
          by_cases hk : k = k₀
          · subst hk
            simp only [Function.update_self]
            rw [hs]
            field_simp [hk₀]
            ring
          · simp [Function.update_of_ne hk]
        · dsimp only
          rw [hs]
          field_simp [hk₀]
      right_inv := fun γ' => by
        funext k
        by_cases hk : k = k₀
        · subst hk; simp
        · simp [Function.update_of_ne hk] }
  have hcard := Fintype.card_congr φ
  rw [Fintype.card_prod, Fintype.card_subtype] at hcard
  exact hcard

/--
**Degree-2 VOLEitH Soundness Bound:**
Over any field `K`, if a cheating prover has nonzero compressed residual `R_γ ≠ 0`,
then at most `2` challenges `Δ` in any finite challenge set `S : Finset K` can satisfy
`R_γ * Δ^2 + c1 * Δ + c0 = 0`.
-/
theorem vole_degree2_roots_le_two {K : Type*} [Field K] [DecidableEq K]
    (R_γ c1 c0 : K) (hR : R_γ ≠ 0) (S : Finset K) :
    (S.filter (fun Δ : K => R_γ * Δ ^ 2 + c1 * Δ + c0 = 0)).card ≤ 2 := by
  let p : Polynomial K := C R_γ * X ^ 2 + C c1 * X + C c0
  have hp_deg : p.natDegree = 2 := by
    have h1 : (C R_γ * X ^ 2 : Polynomial K).natDegree = 2 := by
      rw [Polynomial.natDegree_C_mul_X_pow 2 R_γ hR]
    have h2 : (C c1 * X + C c0 : Polynomial K).natDegree < (C R_γ * X ^ 2 : Polynomial K).natDegree := by
      rw [h1]
      have hd1 : (C c1 * X : Polynomial K).natDegree ≤ 1 := by
        calc (C c1 * X : Polynomial K).natDegree
            ≤ (C c1 : Polynomial K).natDegree + (X : Polynomial K).natDegree := natDegree_mul_le
          _ = 0 + 1 := by simp
          _ = 1 := by omega
      have hd0 : (C c0 : Polynomial K).natDegree ≤ 0 := by simp
      have hsum : (C c1 * X + C c0 : Polynomial K).natDegree ≤ max (C c1 * X : Polynomial K).natDegree (C c0 : Polynomial K).natDegree :=
        natDegree_add_le _ _
      omega
    have heq : p = C R_γ * X ^ 2 + (C c1 * X + C c0) := by ring
    rw [heq, Polynomial.natDegree_add_eq_left_of_natDegree_lt h2, h1]
  have hp_ne : p ≠ 0 := by
    intro h0
    rw [h0] at hp_deg
    simp at hp_deg
  have hsub : (S.filter (fun Δ : K => R_γ * Δ ^ 2 + c1 * Δ + c0 = 0)) ⊆ p.roots.toFinset := by
    intro Δ hΔ
    simp only [Finset.mem_filter, Multiset.mem_toFinset, Polynomial.mem_roots hp_ne,
      Polynomial.IsRoot] at hΔ ⊢
    simpa [p, eval_add, eval_mul, eval_pow, eval_C, eval_X] using hΔ.2
  calc (S.filter (fun Δ : K => R_γ * Δ ^ 2 + c1 * Δ + c0 = 0)).card
      ≤ p.roots.toFinset.card := Finset.card_le_card hsub
    _ ≤ p.roots.card := Multiset.toFinset_card_le p.roots
    _ ≤ p.natDegree := Polynomial.card_roots' p
    _ = 2 := hp_deg

/-- Exact rational one-shot soundness error formula `1/q^PAD + 1/|K| + 2/M^τ`. -/
def oneshotSoundnessError (q PAD K_card M τ : ℕ) : ℚ :=
  (1 : ℚ) / (q ^ PAD : ℚ) + (1 : ℚ) / (K_card : ℚ) + (2 : ℚ) / (M ^ τ : ℚ)

/--
**Normative `Polaron-128f` Soundness (`SPEC.md` §3):**
`1/251^18 + 1/251^17 + 2/250^17 < 1 / 2^133` (and strictly `< 59 / 2^139`, i.e., `133.86` bits).
-/
theorem polaron128f_soundness_bound :
    oneshotSoundnessError 251 18 (251 ^ 17) 250 17 < (1 : ℚ) / (2 ^ 133 : ℚ) ∧
    oneshotSoundnessError 251 18 (251 ^ 17) 250 17 < (59 : ℚ) / (2 ^ 139 : ℚ) := by
  unfold oneshotSoundnessError
  norm_num

/--
**Normative `Polaron-128s` Soundness (`SPEC.md` §4):**
`1/2^144 + 1/2^136 + 2/256^17 = 769 / 2^144 < 1 / 2^134` (`134.41` bits).
-/
theorem polaron128s_soundness_bound :
    oneshotSoundnessError 2 144 (2 ^ 136) 256 17 = (769 : ℚ) / (2 ^ 144 : ℚ) ∧
    oneshotSoundnessError 2 144 (2 ^ 136) 256 17 < (1 : ℚ) / (2 ^ 134 : ℚ) := by
  unfold oneshotSoundnessError
  norm_num

end

end PolaronFormal.VoleSoundness
