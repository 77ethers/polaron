module

public import Mathlib.Algebra.Polynomial.Roots
public import Mathlib.Algebra.Polynomial.Degree.Operations
public import Mathlib.Data.Fintype.Card
public import Mathlib.Data.Fintype.Pi
public import Mathlib.Data.Rat.Defs
import Mathlib.Tactic

/-!
# Machine-Checked VOLEitH One-Shot & Round-by-Round Soundness Bounds (Paper Theorems 1 & 2)

Proves with zero `sorry`, zero `native_decide`, and only standard Lean axioms:
1. `universal_hash_zero_card`: Over any finite field `F`, for any nonzero error vector
   `(e_main, e_pad) ≠ 0`, at most `|F|^(P*L - P)` consistency matrices `H' : F^(P × L)`
   satisfy `[H' | I_P] (e_main, e_pad) = 0` (exact collision probability `≤ 1 / |F|^P`).
2. `lincomb_zero_card`: Over any finite field `K`, if a residual vector `r : Fin m → K`
   is nonzero (`∃ k, r k ≠ 0`), then **exactly** `|K|^(m-1)` weight vectors `γ : Fin m → K`
   satisfy `∑ k, γ k * r k = 0` (exact probability `1 / |K|`).
3. `vole_degree2_roots_le_two`: Over any field `K`, if the compressed residual `R_γ ≠ 0`,
   then the degree-2 verification polynomial `R_γ Δ^2 + c1 Δ + c0` has **at most 2**
   solutions `Δ` in any finite challenge domain `S : Finset K`.
4. `selective_failure_class_sum_le_one`: For any partition of `τ` trees into `d` nonempty
   witness-equivalence classes of sizes `c_a ≥ 1` (`∑ c_a = τ ≤ M`),
   `∑_a (1 / M)^(τ - c_a) ≤ 1`, ruling out adaptive class cherry-picking in the interactive bound.
5. `polaron128f_soundness_bound` & `polaron128s_soundness_bound`: Exact rational
   interactive one-shot (`C(τ, 2)/q^PAD + 1/|K| + 2/M^τ`) and 5-pass round-by-round
   (`ε₁ = C(τ, 2)/q^PAD + τ/|K|`, `ε₂ = 2/M^τ`) soundness inequalities proving:
     - `Polaron-128f`: `ε_1shot < 1 / 2^133` (`133.64` bits), `ε₁ < 1 / 2^131`, `ε₂ < 1 / 2^134`
     - `Polaron-128s`: `ε_1shot = 904 / 2^144 < 1 / 2^134` (`134.18` bits), `ε₁ = 4488 / 2^144 < 1 / 2^131`, `ε₂ = 1 / 2^135`
-/

namespace PolaronFormal.VoleSoundness

open Polynomial

@[expose] public section

/--
**Universal Consistency Hash Soundness (Exact Counting):**
Over any finite field `F`, for any nonzero vector `(e_main, e_pad) ∈ F^L × F^P`,
the fraction of matrices `H' ∈ F^(P × L)` annihilating `[H' | I_P](e_main, e_pad)`
is at most `1 / |F|^P` (exact equality when `e_main ≠ 0`, and `0` when `e_main = 0`
and `e_pad ≠ 0`).
-/
theorem universal_hash_zero_card {F : Type*} [Field F] [Fintype F] [DecidableEq F]
    {P L : ℕ} (e_main : Fin L → F) (e_pad : Fin P → F)
    (hnonzero : (∃ j₀ : Fin L, e_main j₀ ≠ 0) ∨ (∃ i₀ : Fin P, e_pad i₀ ≠ 0)) :
    (Finset.univ.filter (fun H : Fin P → Fin L → F =>
        ∀ i : Fin P, (∑ j : Fin L, H i j * e_main j) + e_pad i = 0)).card
      * (Fintype.card F) ^ P
      ≤ Fintype.card (Fin P → Fin L → F) := by
  by_cases hmain : ∃ j₀ : Fin L, e_main j₀ ≠ 0
  · rcases hmain with ⟨j₀, hj₀⟩
    let Z := { H : Fin P → Fin L → F // ∀ i : Fin P, (∑ j : Fin L, H i j * e_main j) + e_pad i = 0 }
    let φ : Z × (Fin P → F) ≃ (Fin P → Fin L → F) :=
      { toFun := fun ⟨⟨H, _⟩, t⟩ i => Function.update (H i) j₀ (H i j₀ + t i)
        invFun := fun H' =>
          let s : Fin P → F := fun i => (∑ j : Fin L, H' i j * e_main j) + e_pad i
          let t : Fin P → F := fun i => s i * (e_main j₀)⁻¹
          let H : Fin P → Fin L → F := fun i => Function.update (H' i) j₀ (H' i j₀ - t i)
          have hH : ∀ i : Fin P, (∑ j : Fin L, H i j * e_main j) + e_pad i = 0 := by
            intro i
            have hsplit : ∀ f : Fin L → F,
                (∑ j : Fin L, f j * e_main j)
                  = f j₀ * e_main j₀ + ∑ j ∈ Finset.univ.erase j₀, f j * e_main j := fun f => by
              rw [← Finset.add_sum_erase _ _ (Finset.mem_univ j₀)]
            rw [hsplit (H i)]
            have heq : ∑ j ∈ Finset.univ.erase j₀, H i j * e_main j
                = ∑ j ∈ Finset.univ.erase j₀, H' i j * e_main j := by
              refine Finset.sum_congr rfl fun j hj => ?_
              simp [H, Function.update_of_ne (Finset.ne_of_mem_erase hj)]
            rw [heq]
            have hbase : ∑ j ∈ Finset.univ.erase j₀, H' i j * e_main j
                = s i - e_pad i - H' i j₀ * e_main j₀ := by
              have := hsplit (H' i)
              dsimp only [s]
              linear_combination -this
            rw [hbase]
            simp only [H, Function.update_self, t]
            field_simp [hj₀]
            ring
          (⟨H, hH⟩, t)
        left_inv := fun ⟨⟨H, hH⟩, t⟩ => by
          have hs : ∀ i : Fin P,
              (∑ j : Fin L, Function.update (H i) j₀ (H i j₀ + t i) j * e_main j) + e_pad i
                = t i * e_main j₀ := by
            intro i
            rw [← Finset.add_sum_erase _ _ (Finset.mem_univ j₀)]
            have heq : ∑ j ∈ Finset.univ.erase j₀,
                Function.update (H i) j₀ (H i j₀ + t i) j * e_main j
                = ∑ j ∈ Finset.univ.erase j₀, H i j * e_main j := by
              refine Finset.sum_congr rfl fun j hj => ?_
              simp [Function.update_of_ne (Finset.ne_of_mem_erase hj)]
            rw [heq]
            have hbase : ∑ j ∈ Finset.univ.erase j₀, H i j * e_main j + e_pad i
                = -(H i j₀ * e_main j₀) := by
              have hsum := Finset.add_sum_erase Finset.univ (fun j => H i j * e_main j) (Finset.mem_univ j₀)
              have hi := hH i
              linear_combination hi + hsum
            rw [Function.update_self]
            linear_combination hbase
          apply Prod.ext
          · apply Subtype.ext
            funext i j
            by_cases hj : j = j₀
            · subst hj
              simp only [Function.update_self]
              rw [hs i]
              field_simp [hj₀]
              ring
            · simp [Function.update_of_ne hj]
          · funext i
            dsimp only
            rw [hs i]
            field_simp [hj₀]
        right_inv := fun H' => by
          funext i j
          by_cases hj : j = j₀
          · subst hj; simp
          · simp [Function.update_of_ne hj] }
    have hcard := Fintype.card_congr φ
    rw [Fintype.card_prod, Fintype.card_subtype, Fintype.card_pi_const] at hcard
    exact le_of_eq hcard
  · push Not at hmain
    have hpad : ∃ i₀ : Fin P, e_pad i₀ ≠ 0 := by
      rcases hnonzero with ⟨j₀, hj₀⟩ | h
      · exact absurd hj₀ (not_not.mpr (hmain j₀))
      · exact h
    rcases hpad with ⟨i₀, hi₀⟩
    have hempty : Finset.univ.filter (fun H : Fin P → Fin L → F =>
        ∀ i : Fin P, (∑ j : Fin L, H i j * e_main j) + e_pad i = 0) = ∅ := by
      rw [Finset.filter_eq_empty_iff]
      intro H _ hAll
      have hi := hAll i₀
      simp [hmain] at hi
      exact hi₀ hi
    rw [hempty, Finset.card_empty, zero_mul]
    exact Nat.zero_le _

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

/--
**Selective-Failure Partition Cancellation Lemma (Paper Theorem 1):**
When a cheating prover commits to `d` distinct aligned-vector equivalence classes of
nonempty sizes `c_a ≥ 1` summing to `τ ≤ M`, the sum of outside-tree guessing
probabilities `∑_a (1 / M)^(τ - c_a)` is bounded by `1`. Thus adaptive class
cherry-picking over `γ` never amplifies the `1 / |K|` linear-combination error.
-/
theorem selective_failure_class_sum_le_one {d τ M : ℕ} (c : Fin d → ℕ)
    (hpos : ∀ a : Fin d, 0 < c a)
    (hsum : ∑ a : Fin d, c a = τ)
    (hM : τ ≤ M) (hMpos : 0 < M) :
    ∑ a : Fin d, ((1 : ℚ) / (M : ℚ)) ^ (τ - c a) ≤ 1 := by
  by_cases hd0 : d = 0
  · subst hd0
    simp
  · by_cases hd1 : d = 1
    · subst hd1
      have hc0 : c 0 = τ := by
        simpa using hsum
      simp [hc0]
    · have hd_ge2 : 2 ≤ d := by omega
      have hM_qpos : (0 : ℚ) < (M : ℚ) := by exact_mod_cast hMpos
      have hM_ge1 : (1 : ℚ) ≤ (M : ℚ) := by exact_mod_cast hMpos
      have hinv_le1 : (1 : ℚ) / (M : ℚ) ≤ 1 := (div_le_one hM_qpos).mpr hM_ge1
      have hinv_nonneg : (0 : ℚ) ≤ (1 : ℚ) / (M : ℚ) := by positivity
      have hd_le_tau : d ≤ τ := by
        calc d = ∑ _a : Fin d, 1 := by simp
          _ ≤ ∑ a : Fin d, c a := Finset.sum_le_sum fun a _ => hpos a
          _ = τ := hsum
      have hterm : ∀ a : Fin d, ((1 : ℚ) / (M : ℚ)) ^ (τ - c a) ≤ (1 : ℚ) / (M : ℚ) := by
        intro a
        have hexp : 1 ≤ τ - c a := by
          have hb : ∃ b : Fin d, b ≠ a := by
            by_cases ha0 : a.val = 0
            · refine ⟨⟨1, by omega⟩, fun h => ?_⟩
              have hv : (1 : ℕ) = a.val := congrArg Fin.val h
              omega
            · refine ⟨⟨0, by omega⟩, fun h => ?_⟩
              have hv : (0 : ℕ) = a.val := congrArg Fin.val h
              omega
          rcases hb with ⟨b, hba⟩
          have hpair : c a + c b ≤ τ := by
            rw [← hsum]
            have hsub : ({a, b} : Finset (Fin d)) ⊆ Finset.univ := Finset.subset_univ _
            have hle := Finset.sum_le_sum_of_subset_of_nonneg (f := c) hsub (fun x _ _ => Nat.zero_le (c x))
            rw [Finset.sum_pair (Ne.symm hba)] at hle
            exact hle
          have hcb := hpos b
          omega
        calc ((1 : ℚ) / (M : ℚ)) ^ (τ - c a)
            ≤ ((1 : ℚ) / (M : ℚ)) ^ 1 := pow_le_pow_of_le_one hinv_nonneg hinv_le1 hexp
          _ = (1 : ℚ) / (M : ℚ) := pow_one _
      calc ∑ a : Fin d, ((1 : ℚ) / (M : ℚ)) ^ (τ - c a)
          ≤ ∑ _a : Fin d, ((1 : ℚ) / (M : ℚ)) := Finset.sum_le_sum fun a _ => hterm a
        _ = (d : ℚ) * ((1 : ℚ) / (M : ℚ)) := by simp
        _ = (d : ℚ) / (M : ℚ) := by ring
        _ ≤ (τ : ℚ) / (M : ℚ) := by
            apply div_le_div_of_nonneg_right _ (le_of_lt hM_qpos)
            exact_mod_cast hd_le_tau
        _ ≤ 1 := (div_le_one hM_qpos).mpr (by exact_mod_cast hM)

/-- Exact rational interactive one-shot soundness error formula:
    `C(τ, 2) / q^PAD + 1 / |K| + 2 / M^τ`. -/
def oneshotSoundnessError (q PAD K_card M τ : ℕ) : ℚ :=
  ((Nat.choose τ 2 : ℕ) : ℚ) / (q ^ PAD : ℚ) + (1 : ℚ) / (K_card : ℚ) + (2 : ℚ) / (M ^ τ : ℚ)

/-- Exact rational Round-1 round-by-round soundness error for 5-pass Fiat-Shamir:
    `C(τ, 2) / q^PAD + τ / |K|`. -/
def rbrRound1Error (q PAD K_card τ : ℕ) : ℚ :=
  ((Nat.choose τ 2 : ℕ) : ℚ) / (q ^ PAD : ℚ) + (τ : ℚ) / (K_card : ℚ)

/-- Exact rational Round-2 round-by-round soundness error for 5-pass Fiat-Shamir:
    `2 / M^τ`. -/
def rbrRound2Error (M τ : ℕ) : ℚ :=
  (2 : ℚ) / (M ^ τ : ℚ)

/--
**Normative `Polaron-128f` Soundness (`SPEC.md` §3, §6):**
- Interactive one-shot: `136/251^18 + 1/251^17 + 2/250^17 < 1 / 2^133` (`133.64` bits)
- 5-pass RBR Round 1:   `136/251^18 + 17/251^17 < 1 / 2^131` (`131.38` bits)
- 5-pass RBR Round 2:   `2/250^17 < 1 / 2^134` (`134.42` bits)
-/
theorem polaron128f_soundness_bound :
    oneshotSoundnessError 251 18 (251 ^ 17) 250 17 < (1 : ℚ) / (2 ^ 133 : ℚ) ∧
    rbrRound1Error 251 18 (251 ^ 17) 17 < (1 : ℚ) / (2 ^ 131 : ℚ) ∧
    rbrRound2Error 250 17 < (1 : ℚ) / (2 ^ 134 : ℚ) := by
  unfold oneshotSoundnessError rbrRound1Error rbrRound2Error
  norm_num [Nat.choose]

/--
**Normative `Polaron-128s` Soundness (`SPEC.md` §4, §6):**
- Interactive one-shot: `136/2^144 + 1/2^136 + 2/256^17 = 904/2^144 < 1 / 2^134` (`134.18` bits)
- 5-pass RBR Round 1:   `136/2^144 + 17/2^136 = 4488/2^144 < 1 / 2^131` (`131.87` bits)
- 5-pass RBR Round 2:   `2/256^17 = 1 / 2^135` (`135.00` bits)
-/
theorem polaron128s_soundness_bound :
    oneshotSoundnessError 2 144 (2 ^ 136) 256 17 = (904 : ℚ) / (2 ^ 144 : ℚ) ∧
    oneshotSoundnessError 2 144 (2 ^ 136) 256 17 < (1 : ℚ) / (2 ^ 134 : ℚ) ∧
    rbrRound1Error 2 144 (2 ^ 136) 17 = (4488 : ℚ) / (2 ^ 144 : ℚ) ∧
    rbrRound1Error 2 144 (2 ^ 136) 17 < (1 : ℚ) / (2 ^ 131 : ℚ) ∧
    rbrRound2Error 256 17 = (1 : ℚ) / (2 ^ 135 : ℚ) := by
  unfold oneshotSoundnessError rbrRound1Error rbrRound2Error
  norm_num [Nat.choose]

end

end PolaronFormal.VoleSoundness
