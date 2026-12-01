module

public import Mathlib.Data.ZMod.Basic
public import Mathlib.FieldTheory.Finite.Basic
public import Mathlib.RingTheory.AdjoinRoot
public import Mathlib.RingTheory.Polynomial.Basic
import Mathlib.Algebra.Polynomial.Div
import Mathlib.Tactic

/-!
# Machine-Checked Irreducibility & Cardinality of Polaron Extension Fields (`SPEC.md` §3–§4)

Proves with **zero `sorry`** and **zero `native_decide` / `Lean.ofReduceBool`** (pure Lean kernel
reduction + Mathlib's `Irreducible`, `Polynomial`, `ZMod`, `AdjoinRoot.instField`, `Fintype.card`):

1. `rabin_irreducible`: General **Rabin Irreducibility Theorem** over any prime field `ZMod q`.
2. `polaron128f_poly_irreducible` & `polaron128f_field_card`:
   - `f(X) = X^17 + X + 14 ∈ F_251[X]` is irreducible (`SPEC.md` §3.2).
   - `K_128f = AdjoinRoot f` is a finite field of exact cardinality `251^17`.
3. `polaron128s_poly_irreducible` & `polaron128s_field_card`:
   - `P(X) = X^136 + X^5 + X^3 + X^2 + 1 ∈ F_2[X]` is irreducible (`SPEC.md` §4.2).
   - `K_128s = AdjoinRoot P` is a finite field of exact cardinality `2^136`.
-/

namespace PolaronFormal.Fields

open Polynomial

@[expose] public section

/-- Primality of the `Polaron-128f` base field modulus `q = 251`. -/
theorem prime_251 : Nat.Prime 251 := by norm_num

/-- `Fact (Nat.Prime 251)` instance enabling `Field (ZMod 251)`. -/
instance fact_prime_251 : Fact (Nat.Prime 251) := ⟨prime_251⟩

/-- Normative `Polaron-128f` extension polynomial `f(X) = X^17 + X + 14 ∈ F_251[X]`. -/
noncomputable def polaron128f_poly : Polynomial (ZMod 251) :=
  X ^ 17 + X + 14

/-- Normative `Polaron-128s` extension polynomial `P(X) = X^136 + X^5 + X^3 + X^2 + 1 ∈ F_2[X]`. -/
noncomputable def polaron128s_poly : Polynomial (ZMod 2) :=
  X ^ 136 + X ^ 5 + X ^ 3 + X ^ 2 + 1

end

/-! ## Section 1: Elementary Number Theory & General Rabin Irreducibility Theorem -/

private theorem pow_sub_one_dvd_pow_mul_sub_one (q k : ℕ) (hq : 1 ≤ q) :
    ∀ t : ℕ, (q ^ k - 1) ∣ (q ^ (k * t) - 1)
  | 0 => by simp
  | t + 1 => by
    have hih := pow_sub_one_dvd_pow_mul_sub_one q k hq t
    have h1 : 1 ≤ q ^ k := Nat.one_le_pow k q hq
    have h2 : 1 ≤ q ^ (k * t) := Nat.one_le_pow (k * t) q hq
    have hmul : q ^ (k * (t + 1)) = q ^ k * q ^ (k * t) := by
      rw [mul_add, mul_one, pow_add, mul_comm]
    have hle : q ^ k ≤ q ^ k * q ^ (k * t) := Nat.le_mul_of_pos_right _ (by omega)
    have hsplit : q ^ (k * (t + 1)) - 1 = q ^ k * (q ^ (k * t) - 1) + (q ^ k - 1) := by
      rw [hmul, Nat.mul_sub_left_distrib, mul_one]
      omega
    rw [hsplit]
    exact dvd_add (dvd_mul_of_dvd_right hih _) (dvd_refl _)

private theorem dvd_of_pow_sub_one_dvd_pow_sub_one {q k d : ℕ}
    (hq : 2 ≤ q) (hk : 0 < k) (hdvd : (q ^ k - 1) ∣ (q ^ d - 1)) : k ∣ d := by
  have hq1 : 1 ≤ q := by omega
  set t := d / k
  set r := d % k
  have hdiv : d = k * t + r := (Nat.div_add_mod d k).symm
  have hr_lt : r < k := Nat.mod_lt d hk
  have h1 : 1 ≤ q ^ (k * t) := Nat.one_le_pow _ q hq1
  have h2 : 1 ≤ q ^ r := Nat.one_le_pow _ q hq1
  have hpow : q ^ d = q ^ r * q ^ (k * t) := by
    rw [hdiv, pow_add, mul_comm]
  have hle : q ^ r ≤ q ^ r * q ^ (k * t) := Nat.le_mul_of_pos_right _ (by omega)
  have hsplit : q ^ d - 1 = q ^ r * (q ^ (k * t) - 1) + (q ^ r - 1) := by
    rw [hpow, Nat.mul_sub_left_distrib, mul_one]
    omega
  have hleft : (q ^ k - 1) ∣ q ^ r * (q ^ (k * t) - 1) :=
    dvd_mul_of_dvd_right (pow_sub_one_dvd_pow_mul_sub_one q k hq1 t) _
  have hr_dvd : (q ^ k - 1) ∣ (q ^ r - 1) := by
    rw [hsplit] at hdvd
    exact (Nat.dvd_add_right hleft).mp hdvd
  have hpow_lt : q ^ r < q ^ k := Nat.pow_lt_pow_right (by omega) hr_lt
  have hsub_lt : q ^ r - 1 < q ^ k - 1 := by omega
  have hr_zero : q ^ r - 1 = 0 := Nat.eq_zero_of_dvd_of_lt hr_dvd hsub_lt
  have hr_eq : r = 0 := by
    by_contra hne
    have hge : q ^ 1 ≤ q ^ r := Nat.pow_le_pow_right hq1 (Nat.pos_of_ne_zero hne)
    simp at hge
    omega
  exact Nat.dvd_of_mod_eq_zero hr_eq

private theorem zmod_pow_prime_pow {q : ℕ} [Fact q.Prime] (c : ZMod q) :
    ∀ n : ℕ, c ^ (q ^ n) = c
  | 0 => by simp
  | n + 1 => by
    rw [pow_succ, pow_mul, zmod_pow_prime_pow c n, ZMod.pow_card]

private theorem pow_iter_fix {M : Type*} [Monoid M] {a : M} {q k : ℕ}
    (h : a ^ (q ^ k) = a) : ∀ t : ℕ, a ^ (q ^ (k * t)) = a
  | 0 => by simp
  | t + 1 => by
    rw [mul_add, mul_one, pow_add, pow_mul, pow_iter_fix h t, h]

@[expose] public section

/-- Exact finiteness and cardinality `q ^ g.natDegree` for `AdjoinRoot g` over `ZMod q`. -/
theorem adjoinRoot_card {q : ℕ} [Fact q.Prime] (g : Polynomial (ZMod q)) (hg : g ≠ 0) :
    Finite (AdjoinRoot g) ∧
    ∀ [Fintype (AdjoinRoot g)], Fintype.card (AdjoinRoot g) = q ^ g.natDegree := by
  let pb := AdjoinRoot.powerBasis hg
  let e : AdjoinRoot g ≃ (Fin pb.dim → ZMod q) := pb.basis.equivFun.toEquiv
  refine ⟨Finite.of_equiv _ e.symm, ?_⟩
  intro _
  rw [Fintype.card_congr e, Fintype.card_fun, ZMod.card, Fintype.card_fin,
    AdjoinRoot.powerBasis_dim hg]

/--
**General Rabin Irreducibility Theorem over `ZMod q`:**
A monic polynomial `f : Polynomial (ZMod q)` of degree `d > 0` is irreducible if:
1. `f ∣ X ^ (q ^ d) - X`, and
2. `IsCoprime f (X ^ (q ^ (d / p)) - X)` for every prime divisor `p ∣ d`.
-/
theorem rabin_irreducible {q d : ℕ} [Fact q.Prime] (hd : 0 < d)
    (f : Polynomial (ZMod q))
    (hf_monic : f.Monic) (hf_deg : f.natDegree = d)
    (hf_frob : f ∣ X ^ (q ^ d) - X)
    (hf_coprime : ∀ p : ℕ, p.Prime → p ∣ d → IsCoprime f (X ^ (q ^ (d / p)) - X)) :
    Irreducible f := by
  have hq_ge2 : 2 ≤ q := (Fact.out : q.Prime).two_le
  have hf_ne : f ≠ 0 := hf_monic.ne_zero
  have hf_not_unit : ¬ IsUnit f := by
    intro hu
    have h0 : f.natDegree = 0 := Polynomial.natDegree_eq_zero_of_isUnit hu
    omega
  obtain ⟨g, hg_irr, hg_dvd⟩ := WfDvdMonoid.exists_irreducible_factor hf_not_unit hf_ne
  have hg_ne : g ≠ 0 := hg_irr.ne_zero
  set k := g.natDegree
  have hk_pos : 0 < k := by
    by_contra hk0
    have hk_eq : g.natDegree = 0 := by omega
    have hdeg0 : g.degree = 0 := by
      rw [Polynomial.degree_eq_natDegree hg_ne, hk_eq]
      rfl
    exact hg_irr.not_isUnit (Polynomial.isUnit_iff_degree_eq_zero.mpr hdeg0)
  have hk_le_d : k ≤ d := by
    rw [← hf_deg]
    exact Polynomial.natDegree_le_of_dvd hg_dvd hf_ne
  -- Work inside the finite field `L = AdjoinRoot g` of cardinality `q ^ k`.
  have : Fact (Irreducible g) := ⟨hg_irr⟩
  let L := AdjoinRoot g
  have hcard_info := adjoinRoot_card g hg_ne
  have : Finite L := hcard_info.1
  let : Fintype L := Fintype.ofFinite L
  have : DecidableEq L := Classical.decEq L
  have hcardL : Fintype.card (AdjoinRoot g) = q ^ k := hcard_info.2
  have : CharP L q :=
    (RingHom.charP_iff_charP (algebraMap (ZMod q) L) q).mp (inferInstance : CharP (ZMod q) q)
  -- Since `g ∣ f ∣ X^(q^d) - X`, the adjoined root α satisfies `α^(q^d) = α`.
  have hα_frob : (AdjoinRoot.root g) ^ (q ^ d) = AdjoinRoot.root g := by
    have hdvd_g : g ∣ (X ^ (q ^ d) - X : Polynomial (ZMod q)) := dvd_trans hg_dvd hf_frob
    have hmk : AdjoinRoot.mk g (X ^ (q ^ d) - X : Polynomial (ZMod q)) = 0 :=
      (AdjoinRoot.mk_eq_zero).mpr hdvd_g
    have haeval : Polynomial.aeval (AdjoinRoot.root g) (X ^ (q ^ d) - X : Polynomial (ZMod q)) = 0 := by
      rw [AdjoinRoot.aeval_eq]; exact hmk
    simp only [map_sub, map_pow, aeval_X] at haeval
    exact sub_eq_zero.mp haeval
  -- By Frobenius additivity over `CharP L q`, EVERY element of `L` satisfies `x^(q^d) = x`.
  have hL_frob : ∀ x : L, x ^ (q ^ d) = x := by
    intro x
    refine AdjoinRoot.induction_on g x fun p => ?_
    rw [← AdjoinRoot.aeval_eq]
    refine Polynomial.induction_on' p ?_ ?_
    · intro p₁ p₂ h₁ h₂
      rw [map_add, add_pow_char_pow, h₁, h₂]
    · intro n c
      rw [aeval_monomial, mul_pow, ← map_pow, zmod_pow_prime_pow c d]
      congr 1
      rw [← pow_mul, mul_comm n (q ^ d), pow_mul, hα_frob]
  -- Units group `Lˣ` is cyclic of order `q^k - 1`, and every unit has order dividing `q^d - 1`.
  obtain ⟨u, hu_gen⟩ := IsCyclic.exists_generator (α := Lˣ)
  have hu_pow : u ^ (q ^ d - 1) = 1 := by
    apply Units.ext
    push_cast
    have hval : (u : L) ^ (q ^ d) = (u : L) := hL_frob (u : L)
    have hqd_pos : 1 ≤ q ^ d := Nat.one_le_pow d q (by omega)
    have hmul : (u : L) ^ (q ^ d - 1) * (u : L) = 1 * (u : L) := by
      rw [← pow_succ, Nat.sub_add_cancel hqd_pos, hval, one_mul]
    exact mul_right_cancel₀ u.ne_zero hmul
  have hord_dvd : orderOf u ∣ q ^ d - 1 := orderOf_dvd_of_pow_eq_one hu_pow
  have hord_eq : orderOf u = q ^ k - 1 := by
    rw [orderOf_eq_card_of_forall_mem_zpowers hu_gen, Nat.card_eq_fintype_card,
      Fintype.card_units]
    exact congrArg (· - 1) hcardL
  rw [hord_eq] at hord_dvd
  have hk_dvd_d : k ∣ d := dvd_of_pow_sub_one_dvd_pow_sub_one hq_ge2 hk_pos hord_dvd
  -- Rule out `k < d` using coprimality at a prime divisor `p ∣ (d / k)`.
  have hk_eq_d : k = d := by
    by_contra hne
    have hk_lt_d : k < d := lt_of_le_of_ne hk_le_d hne
    rcases hk_dvd_d with ⟨m, hm⟩
    have hm_ne1 : m ≠ 1 := by
      intro hm1
      rw [hm1, mul_one] at hm
      omega
    obtain ⟨p, hp_prime, hp_dvd_m⟩ := Nat.exists_prime_and_dvd hm_ne1
    rcases hp_dvd_m with ⟨t, ht⟩
    have hp_dvd_d : p ∣ d := ⟨k * t, by rw [hm, ht]; ring⟩
    have hdp : d / p = k * t := by
      have hp_pos : 0 < p := hp_prime.pos
      have : d = p * (k * t) := by rw [hm, ht]; ring
      rw [this, Nat.mul_div_right _ hp_pos]
    -- In `L = AdjoinRoot g`, `α^(q^k) = α` by `FiniteField.pow_card`, hence `α^(q^(d/p)) = α`.
    have hα_k : (AdjoinRoot.root g) ^ (q ^ k) = AdjoinRoot.root g := by
      have hc := FiniteField.pow_card (AdjoinRoot.root g)
      rwa [hcardL] at hc
    have hα_dp : (AdjoinRoot.root g) ^ (q ^ (d / p)) = AdjoinRoot.root g := by
      rw [hdp]
      exact pow_iter_fix hα_k t
    have hg_dvd_dp : g ∣ (X ^ (q ^ (d / p)) - X : Polynomial (ZMod q)) := by
      rw [← AdjoinRoot.mk_eq_zero, ← AdjoinRoot.aeval_eq]
      simp [hα_dp]
    obtain ⟨a, b, hab⟩ := hf_coprime p hp_prime hp_dvd_d
    have hg_dvd_one : g ∣ 1 := by
      rw [← hab]
      exact dvd_add (dvd_mul_of_dvd_right hg_dvd a) (dvd_mul_of_dvd_right hg_dvd_dp b)
    exact hg_irr.not_isUnit (isUnit_of_dvd_one hg_dvd_one)
  -- Since `g ∣ f` and `g.natDegree = f.natDegree`, the cofactor `h` is a unit, so `Irreducible f`.
  rcases hg_dvd with ⟨h, hh⟩
  have hh_ne : h ≠ 0 := by
    intro h0
    rw [h0, mul_zero] at hh
    exact hf_ne hh
  have hh_deg0 : h.natDegree = 0 := by
    have hdeg_mul := Polynomial.natDegree_mul hg_ne hh_ne
    rw [← hh, hf_deg] at hdeg_mul
    change d = k + h.natDegree at hdeg_mul
    omega
  have hh_unit : IsUnit h :=
    Polynomial.isUnit_iff_degree_eq_zero.mpr (by rw [Polynomial.degree_eq_natDegree hh_ne, hh_deg0]; rfl)
  obtain ⟨u_h, hu_h⟩ := hh_unit
  have hassoc : Associated g f := ⟨u_h, by rw [hu_h, hh]⟩
  exact hassoc.irreducible hg_irr

end

private theorem isCoprime_of_dvd_sub_and_bezout {R : Type*} [CommRing R]
    {f r u v : Polynomial R} {n : ℕ}
    (hdvd : f ∣ X ^ n - r) (hbez : u * f + v * (r - X) = 1) :
    IsCoprime f (X ^ n - X) := by
  rcases hdvd with ⟨w, hw⟩
  refine ⟨u - v * w, v, ?_⟩
  have hrx : r - X = (X ^ n - X) - f * w := by linear_combination -hw
  linear_combination hbez - v * hrx

private theorem dvd_pow_chain {R : Type*} [CommRing R] {f a b c : Polynomial R} {m : ℕ}
    (h1 : f ∣ a - b) (h2 : f ∣ b ^ m - c) : f ∣ a ^ m - c := by
  have hpow : f ∣ a ^ m - b ^ m := dvd_trans h1 (sub_dvd_pow_sub_pow a b m)
  have heq : a ^ m - c = (a ^ m - b ^ m) + (b ^ m - c) := by ring
  rw [heq]
  exact dvd_add hpow h2

/-! ## Section 2: `Polaron-128f` Pure-Kernel Evaluator & Irreducibility (`X^17 + X + 14 ∈ F_251[X]`) -/

private def add251 : List Nat → List Nat → List Nat
  | [], ys => ys.map (· % 251)
  | xs, [] => xs.map (· % 251)
  | x :: xs, y :: ys => ((x + y) % 251) :: add251 xs ys

private def scale251 (c : Nat) (xs : List Nat) : List Nat :=
  xs.map (fun x => (c * x) % 251)

private def mul251 : List Nat → List Nat → List Nat
  | [], _ => []
  | x :: xs, ys => add251 (scale251 x ys) (0 :: mul251 xs ys)

private def red17Step (xs : List Nat) : List Nat :=
  let lo := xs.take 17
  let hi := xs.drop 17
  add251 lo (add251 (scale251 237 hi) (0 :: scale251 250 hi))

private def mulMod17 (a b : List Nat) : List Nat :=
  red17Step (red17Step (mul251 a b))

private def pows17 (r : List Nat) : Nat → List Nat → List (List Nat)
  | 0, _ => []
  | k + 1, cur => cur :: pows17 r k (mulMod17 cur r)

private def compose17 : List Nat → List (List Nat) → List Nat
  | [], _ => []
  | _, [] => []
  | c :: cs, p :: ps => add251 (scale251 c p) (compose17 cs ps)

private def iterCompose17 (pows : List (List Nat)) : Nat → List Nat → List Nat
  | 0, cur => cur
  | k + 1, cur => iterCompose17 pows k (compose17 cur pows)

private def allZero251 : List Nat → Bool
  | [] => true
  | x :: xs => Nat.beq (x % 251) 0 && allZero251 xs

private def eq251 : List Nat → List Nat → Bool
  | [], ys => allZero251 ys
  | xs, [] => allZero251 xs
  | x :: xs, y :: ys => Nat.beq (x % 251) (y % 251) && eq251 xs ys

private noncomputable def eval251 : List Nat → Polynomial (ZMod 251)
  | [] => 0
  | a :: as => C (a : ZMod 251) + X * eval251 as

private theorem zmod251_cast_mod (n : ℕ) : ((n % 251 : ℕ) : ZMod 251) = (n : ZMod 251) := by
  have h : n = 251 * (n / 251) + n % 251 := (Nat.div_add_mod n 251).symm
  conv_rhs => rw [h]
  push_cast
  have h251 : (251 : ZMod 251) = 0 := by decide
  rw [h251, zero_mul, zero_add]

private theorem eval251_map_mod (xs : List Nat) :
    eval251 (xs.map (· % 251)) = eval251 xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.map_cons, eval251, zmod251_cast_mod, ih]

private theorem eval251_add251 (xs ys : List Nat) :
    eval251 (add251 xs ys) = eval251 xs + eval251 ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys <;> simp [add251, eval251, eval251_map_mod]
  | cons x xs ih =>
    cases ys with
    | nil => simp [add251, eval251, eval251_map_mod]
    | cons y ys =>
      simp only [add251, eval251, zmod251_cast_mod, Nat.cast_add, map_add, ih]
      ring

private theorem eval251_scale251 (c : Nat) (xs : List Nat) :
    eval251 (scale251 c xs) = C (c : ZMod 251) * eval251 xs := by
  induction xs with
  | nil => simp [scale251, eval251]
  | cons x xs ih =>
    simp only [scale251, List.map_cons, eval251, zmod251_cast_mod, Nat.cast_mul, map_mul]
    change C (c : ZMod 251) * C (x : ZMod 251) + X * eval251 (scale251 c xs) = _
    rw [ih]
    ring

private theorem eval251_mul251 (xs ys : List Nat) :
    eval251 (mul251 xs ys) = eval251 xs * eval251 ys := by
  induction xs with
  | nil => simp [mul251, eval251]
  | cons x xs ih =>
    simp only [mul251, eval251_add251, eval251_scale251, eval251, Nat.cast_zero, map_zero,
      zero_add, ih]
    ring

private theorem eval251_append (xs ys : List Nat) :
    eval251 (xs ++ ys) = eval251 xs + X ^ xs.length * eval251 ys := by
  induction xs with
  | nil => simp [eval251]
  | cons x xs ih =>
    simp only [List.cons_append, eval251, List.length_cons, ih, pow_succ']
    ring

private theorem eval251_red17Step (xs : List Nat) :
    polaron128f_poly ∣ eval251 xs - eval251 (red17Step xs) := by
  unfold red17Step
  dsimp only
  rw [eval251_add251, eval251_add251, eval251_scale251]
  change polaron128f_poly ∣ eval251 xs -
    (eval251 (xs.take 17) + (C (237 : ZMod 251) * eval251 (xs.drop 17) +
      (C ((0 : ℕ) : ZMod 251) + X * eval251 (scale251 250 (xs.drop 17)))))
  rw [eval251_scale251]
  by_cases hlen : 17 ≤ xs.length
  · have htake : (xs.take 17).length = 17 := by simp [List.length_take, hlen]
    have hsplit : eval251 xs = eval251 (xs.take 17) + X ^ 17 * eval251 (xs.drop 17) := by
      conv_lhs => rw [← List.take_append_drop 17 xs]
      rw [eval251_append, htake]
    rw [hsplit]
    have h237 : (-C (237 : ZMod 251) : Polynomial (ZMod 251)) = 14 := by
      have : -(237 : ZMod 251) = 14 := by decide
      rw [← map_neg, this]; rfl
    have h250 : (-C (250 : ZMod 251) : Polynomial (ZMod 251)) = 1 := by
      have : -(250 : ZMod 251) = 1 := by decide
      rw [← map_neg, this]; rfl
    refine ⟨eval251 (xs.drop 17), ?_⟩
    unfold polaron128f_poly
    have h0 : C ((0 : ℕ) : ZMod 251) = 0 := by simp
    rw [h0]
    linear_combination (h237 + X * h250) * eval251 (xs.drop 17)
  · have hdrop : xs.drop 17 = [] := List.drop_eq_nil_of_le (by omega)
    have htake : xs.take 17 = xs := List.take_of_length_le (by omega)
    rw [hdrop, htake]
    simp [eval251]

private theorem eval251_mulMod17 (a b : List Nat) :
    polaron128f_poly ∣ eval251 a * eval251 b - eval251 (mulMod17 a b) := by
  unfold mulMod17
  have h1 := eval251_red17Step (mul251 a b)
  have h2 := eval251_red17Step (red17Step (mul251 a b))
  rw [eval251_mul251] at h1
  have heq : eval251 a * eval251 b - eval251 (red17Step (red17Step (mul251 a b))) =
      (eval251 a * eval251 b - eval251 (red17Step (mul251 a b))) +
      (eval251 (red17Step (mul251 a b)) - eval251 (red17Step (red17Step (mul251 a b)))) := by ring
  rw [heq]
  exact dvd_add h1 h2

private theorem eval251_allZero (xs : List Nat) (h : allZero251 xs = true) :
    eval251 xs = 0 := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [allZero251, Bool.and_eq_true, Nat.beq_eq] at h
    have hx : (x : ZMod 251) = 0 := by
      rw [← zmod251_cast_mod, h.1]; rfl
    simp [eval251, hx, ih h.2]

private theorem eval251_eq_of_eq251 (xs ys : List Nat) (h : eq251 xs ys = true) :
    eval251 xs = eval251 ys := by
  induction xs generalizing ys with
  | nil =>
    simp only [eq251] at h
    rw [eval251, eval251_allZero ys h]
  | cons x xs ih =>
    cases ys with
    | nil =>
      simp only [eq251] at h
      rw [eval251, eval251_allZero (x :: xs) h]
    | cons y ys =>
      simp only [eq251, Bool.and_eq_true, Nat.beq_eq] at h
      have hxy : (x : ZMod 251) = (y : ZMod 251) := by
        rw [← zmod251_cast_mod x, ← zmod251_cast_mod y, h.1]
      simp only [eval251, hxy, ih ys h.2]

private theorem add251_length (xs ys : List Nat) :
    (add251 xs ys).length = max xs.length ys.length := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp [add251]
  | cons x xs ih =>
    cases ys with
    | nil => simp [add251]
    | cons y ys => simp [add251, ih]

private theorem mul251_length_le (xs ys : List Nat) :
    (mul251 xs ys).length ≤ xs.length + ys.length := by
  induction xs with
  | nil => simp [mul251]
  | cons x xs ih =>
    simp only [mul251, add251_length, scale251, List.length_map, List.length_cons]
    omega

private theorem red17Step_length_le (xs : List Nat) (h : xs.length ≤ 34) :
    (red17Step xs).length ≤ max 17 (xs.length - 16) := by
  unfold red17Step
  simp only [add251_length, scale251, List.length_map, List.length_take, List.length_drop,
    List.length_cons]
  omega

private theorem mulMod17_length_le (a b : List Nat) (ha : a.length ≤ 17) (hb : b.length ≤ 17) :
    (mulMod17 a b).length ≤ 17 := by
  unfold mulMod17
  have hm : (mul251 a b).length ≤ 34 := by
    have := mul251_length_le a b; omega
  have h1 : (red17Step (mul251 a b)).length ≤ 18 := by
    have := red17Step_length_le (mul251 a b) hm; omega
  have h2 := red17Step_length_le (red17Step (mul251 a b)) (by omega)
  omega

private theorem pows17_forall_length_le (r : List Nat) (hr : r.length ≤ 17) :
    ∀ (k : ℕ) (cur : List Nat), cur.length ≤ 17 →
      ∀ p ∈ pows17 r k cur, p.length ≤ 17
  | 0, _, _, _, hp => by simp [pows17] at hp
  | k + 1, cur, hcur, p, hp => by
    simp only [pows17, List.mem_cons] at hp
    rcases hp with rfl | hp'
    · exact hcur
    · exact pows17_forall_length_le r hr k (mulMod17 cur r) (mulMod17_length_le cur r hcur hr) p hp'

private theorem compose17_length_le :
    ∀ (cs : List Nat) (ps : List (List Nat)), (∀ p ∈ ps, p.length ≤ 17) →
      (compose17 cs ps).length ≤ 17
  | [], _, _ => by simp [compose17]
  | _ :: _, [], _ => by simp [compose17]
  | c :: cs, p :: ps, hps => by
    simp only [compose17, add251_length, scale251, List.length_map]
    have hp : p.length ≤ 17 := hps p (by simp)
    have hrest : (compose17 cs ps).length ≤ 17 :=
      compose17_length_le cs ps (fun q hq => hps q (by simp [hq]))
    omega

private theorem eval251_pow_251_cons (c : Nat) (cs : List Nat) :
    (eval251 (c :: cs)) ^ 251 = C (c : ZMod 251) + X ^ 251 * (eval251 cs) ^ 251 := by
  simp only [eval251]
  have hadd : (C (c : ZMod 251) + X * eval251 cs) ^ 251 =
      (C (c : ZMod 251)) ^ 251 + (X * eval251 cs) ^ 251 := by
    simpa [pow_one] using add_pow_char_pow (C (c : ZMod 251)) (X * eval251 cs) 251 1
  rw [hadd, ← map_pow, ZMod.pow_card, mul_pow]

private theorem dvd_compose17_pows17 (r : List Nat)
    (hr : polaron128f_poly ∣ X ^ 251 - eval251 r) :
    ∀ (k : ℕ) (cs cur : List Nat), cs.length ≤ k →
      polaron128f_poly ∣ eval251 cur * (eval251 cs) ^ 251 - eval251 (compose17 cs (pows17 r k cur))
  | _, [], _, _ => by simp [compose17, eval251]
  | 0, _ :: _, _, hlen => by simp at hlen
  | k + 1, c :: cs, cur, hlen => by
    simp only [pows17, compose17, eval251_add251, eval251_scale251, eval251_pow_251_cons]
    have hlen' : cs.length ≤ k := by simpa using hlen
    have hih := dvd_compose17_pows17 r hr k cs (mulMod17 cur r) hlen'
    have hmul := eval251_mulMod17 cur r
    have hstep : polaron128f_poly ∣ eval251 cur * X ^ 251 - eval251 (mulMod17 cur r) := by
      have h1 : polaron128f_poly ∣ eval251 cur * (X ^ 251 - eval251 r) := dvd_mul_of_dvd_right hr _
      have heq : eval251 cur * X ^ 251 - eval251 (mulMod17 cur r) =
          eval251 cur * (X ^ 251 - eval251 r) +
          (eval251 cur * eval251 r - eval251 (mulMod17 cur r)) := by ring
      rw [heq]
      exact dvd_add h1 hmul
    have hterm : polaron128f_poly ∣
        eval251 cur * X ^ 251 * (eval251 cs) ^ 251 - eval251 (compose17 cs (pows17 r k (mulMod17 cur r))) := by
      have h1 : polaron128f_poly ∣ (eval251 cur * X ^ 251 - eval251 (mulMod17 cur r)) * (eval251 cs) ^ 251 :=
        dvd_mul_of_dvd_left hstep _
      have heq : eval251 cur * X ^ 251 * (eval251 cs) ^ 251 -
            eval251 (compose17 cs (pows17 r k (mulMod17 cur r))) =
          (eval251 cur * X ^ 251 - eval251 (mulMod17 cur r)) * (eval251 cs) ^ 251 +
          (eval251 (mulMod17 cur r) * (eval251 cs) ^ 251 -
            eval251 (compose17 cs (pows17 r k (mulMod17 cur r)))) := by ring
      rw [heq]
      exact dvd_add h1 hih
    have hfinal : eval251 cur * (C (c : ZMod 251) + X ^ 251 * (eval251 cs) ^ 251) -
        (C (c : ZMod 251) * eval251 cur + eval251 (compose17 cs (pows17 r k (mulMod17 cur r)))) =
        eval251 cur * X ^ 251 * (eval251 cs) ^ 251 -
          eval251 (compose17 cs (pows17 r k (mulMod17 cur r))) := by ring
    rw [hfinal]
    exact hterm

private theorem dvd_iterCompose17 (r : List Nat) (hr_len : r.length ≤ 17)
    (hr : polaron128f_poly ∣ X ^ 251 - eval251 r) :
    ∀ (steps : ℕ) (cur : List Nat), cur.length ≤ 17 →
      polaron128f_poly ∣ (eval251 cur) ^ (251 ^ steps) -
        eval251 (iterCompose17 (pows17 r 17 [1]) steps cur)
  | 0, cur, _ => by simp [iterCompose17]
  | steps + 1, cur, hcur => by
    simp only [iterCompose17]
    have hpows_len : ∀ p ∈ pows17 r 17 [1], p.length ≤ 17 :=
      pows17_forall_length_le r hr_len 17 [1] (by decide)
    have hnext_len : (compose17 cur (pows17 r 17 [1])).length ≤ 17 :=
      compose17_length_le cur _ hpows_len
    have h1 : polaron128f_poly ∣ (eval251 cur) ^ 251 - eval251 (compose17 cur (pows17 r 17 [1])) := by
      have := dvd_compose17_pows17 r hr 17 cur [1] hcur
      have hone : eval251 [1] = 1 := by simp [eval251]
      simpa [hone] using this
    have h2 := dvd_iterCompose17 r hr_len hr steps (compose17 cur (pows17 r 17 [1])) hnext_len
    have hpow : (eval251 cur) ^ (251 ^ (steps + 1)) = ((eval251 cur) ^ 251) ^ (251 ^ steps) := by
      rw [pow_succ', pow_mul]
    rw [hpow]
    exact dvd_pow_chain h1 h2

-- Precomputed binary-exponentiation chain for `X^251 mod (X^17 + X + 14)` and Bézout cofactors.
private def p128f_f : List Nat := [14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
private def p128f_s0 : List Nat := [0, 1]
private def p128f_s1 : List Nat := [0, 0, 1]
private def p128f_s2 : List Nat := [0, 0, 0, 0, 1]
private def p128f_s3 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 1]
private def p128f_s4 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
private def p128f_s5 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 237, 250]
private def p128f_s6 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 17, 165, 209, 250]
private def p128f_s7 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 221, 236, 194, 47, 93, 151, 153, 250]
private def p128f_a1 : List Nat := [0, 0, 0, 1]
private def p128f_a2 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
private def p128f_a3 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 237, 250]
private def p128f_a4 : List Nat := [0, 0, 0, 0, 0, 0, 0, 0, 17, 165, 209, 250]
private def p128f_a5 : List Nat := [0, 0, 0, 0, 221, 236, 194, 47, 93, 151, 153, 250]
private def p128f_r1 : List Nat := [166, 179, 99, 68, 220, 68, 132, 76, 205, 2, 41, 250, 0, 147, 147, 131, 145]
private def p128f_u1 : List Nat := [186, 197, 219, 197, 13, 182, 241, 203, 218, 168, 61, 73, 143, 26, 60, 232]
private def p128f_v1 : List Nat := [7, 5, 246, 160, 93, 98, 128, 164, 82, 241, 53, 135, 41, 36, 92, 45, 149]

private theorem p128f_chk_s1 : eq251 (mulMod17 p128f_s0 p128f_s0) p128f_s1 = true := rfl
private theorem p128f_chk_s2 : eq251 (mulMod17 p128f_s1 p128f_s1) p128f_s2 = true := rfl
private theorem p128f_chk_s3 : eq251 (mulMod17 p128f_s2 p128f_s2) p128f_s3 = true := rfl
private theorem p128f_chk_s4 : eq251 (mulMod17 p128f_s3 p128f_s3) p128f_s4 = true := rfl
private theorem p128f_chk_s5 : eq251 (mulMod17 p128f_s4 p128f_s4) p128f_s5 = true := rfl
private theorem p128f_chk_s6 : eq251 (mulMod17 p128f_s5 p128f_s5) p128f_s6 = true := rfl
private theorem p128f_chk_s7 : eq251 (mulMod17 p128f_s6 p128f_s6) p128f_s7 = true := rfl
private theorem p128f_chk_a1 : eq251 (mulMod17 p128f_s0 p128f_s1) p128f_a1 = true := rfl
private theorem p128f_chk_a2 : eq251 (mulMod17 p128f_a1 p128f_s3) p128f_a2 = true := rfl
private theorem p128f_chk_a3 : eq251 (mulMod17 p128f_a2 p128f_s4) p128f_a3 = true := rfl
private theorem p128f_chk_a4 : eq251 (mulMod17 p128f_a3 p128f_s5) p128f_a4 = true := rfl
private theorem p128f_chk_a5 : eq251 (mulMod17 p128f_a4 p128f_s6) p128f_a5 = true := rfl
private theorem p128f_chk_r1 : eq251 (mulMod17 p128f_a5 p128f_s7) p128f_r1 = true := rfl
set_option maxRecDepth 4096 in
private theorem p128f_chk_r17 :
    eq251 (iterCompose17 (pows17 p128f_r1 17 [1]) 16 p128f_r1) p128f_s0 = true := rfl
private theorem p128f_chk_bezout :
    eq251 (add251 (mul251 p128f_u1 p128f_f)
      (mul251 p128f_v1 (add251 p128f_r1 [0, 250]))) [1] = true := rfl

private theorem dvd_mul_step251 {a b : Polynomial (ZMod 251)} {la lb lc : List Nat}
    (ha : polaron128f_poly ∣ a - eval251 la)
    (hb : polaron128f_poly ∣ b - eval251 lb)
    (hchk : eq251 (mulMod17 la lb) lc = true) :
    polaron128f_poly ∣ a * b - eval251 lc := by
  have heq : eval251 (mulMod17 la lb) = eval251 lc := eval251_eq_of_eq251 _ _ hchk
  have hm : polaron128f_poly ∣ eval251 la * eval251 lb - eval251 lc := by
    rw [← heq]; exact eval251_mulMod17 la lb
  have h1 : polaron128f_poly ∣ a * b - eval251 la * eval251 lb := by
    have : a * b - eval251 la * eval251 lb =
        (a - eval251 la) * b + eval251 la * (b - eval251 lb) := by ring
    rw [this]
    exact dvd_add (dvd_mul_of_dvd_left ha b) (dvd_mul_of_dvd_right hb _)
  have h2 : a * b - eval251 lc = (a * b - eval251 la * eval251 lb) +
      (eval251 la * eval251 lb - eval251 lc) := by ring
  rw [h2]
  exact dvd_add h1 hm

private theorem p128f_dvd_r1 : polaron128f_poly ∣ X ^ 251 - eval251 p128f_r1 := by
  have hs0 : polaron128f_poly ∣ X ^ 1 - eval251 p128f_s0 := by simp [p128f_s0, eval251]
  have hs1 : polaron128f_poly ∣ X ^ 2 - eval251 p128f_s1 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 2 = X ^ 1 * X ^ 1 by ring]
    exact dvd_mul_step251 hs0 hs0 p128f_chk_s1
  have hs2 : polaron128f_poly ∣ X ^ 4 - eval251 p128f_s2 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 4 = X ^ 2 * X ^ 2 by ring]
    exact dvd_mul_step251 hs1 hs1 p128f_chk_s2
  have hs3 : polaron128f_poly ∣ X ^ 8 - eval251 p128f_s3 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 8 = X ^ 4 * X ^ 4 by ring]
    exact dvd_mul_step251 hs2 hs2 p128f_chk_s3
  have hs4 : polaron128f_poly ∣ X ^ 16 - eval251 p128f_s4 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 16 = X ^ 8 * X ^ 8 by ring]
    exact dvd_mul_step251 hs3 hs3 p128f_chk_s4
  have hs5 : polaron128f_poly ∣ X ^ 32 - eval251 p128f_s5 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 32 = X ^ 16 * X ^ 16 by ring]
    exact dvd_mul_step251 hs4 hs4 p128f_chk_s5
  have hs6 : polaron128f_poly ∣ X ^ 64 - eval251 p128f_s6 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 64 = X ^ 32 * X ^ 32 by ring]
    exact dvd_mul_step251 hs5 hs5 p128f_chk_s6
  have hs7 : polaron128f_poly ∣ X ^ 128 - eval251 p128f_s7 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 128 = X ^ 64 * X ^ 64 by ring]
    exact dvd_mul_step251 hs6 hs6 p128f_chk_s7
  have ha1 : polaron128f_poly ∣ X ^ 3 - eval251 p128f_a1 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 3 = X ^ 1 * X ^ 2 by ring]
    exact dvd_mul_step251 hs0 hs1 p128f_chk_a1
  have ha2 : polaron128f_poly ∣ X ^ 11 - eval251 p128f_a2 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 11 = X ^ 3 * X ^ 8 by ring]
    exact dvd_mul_step251 ha1 hs3 p128f_chk_a2
  have ha3 : polaron128f_poly ∣ X ^ 27 - eval251 p128f_a3 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 27 = X ^ 11 * X ^ 16 by ring]
    exact dvd_mul_step251 ha2 hs4 p128f_chk_a3
  have ha4 : polaron128f_poly ∣ X ^ 59 - eval251 p128f_a4 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 59 = X ^ 27 * X ^ 32 by ring]
    exact dvd_mul_step251 ha3 hs5 p128f_chk_a4
  have ha5 : polaron128f_poly ∣ X ^ 123 - eval251 p128f_a5 := by
    rw [show (X : Polynomial (ZMod 251)) ^ 123 = X ^ 59 * X ^ 64 by ring]
    exact dvd_mul_step251 ha4 hs6 p128f_chk_a5
  rw [show (X : Polynomial (ZMod 251)) ^ 251 = X ^ 123 * X ^ 128 by ring]
  exact dvd_mul_step251 ha5 hs7 p128f_chk_r1

private theorem polaron128f_poly_monic_deg :
    polaron128f_poly.Monic ∧ polaron128f_poly.natDegree = 17 := by
  have hlt : (X + 14 : Polynomial (ZMod 251)).natDegree < (X ^ 17 : Polynomial (ZMod 251)).natDegree := by
    rw [natDegree_X_pow]
    have h1 : (X : Polynomial (ZMod 251)).natDegree ≤ 1 := by simp
    have h2 : (14 : Polynomial (ZMod 251)).natDegree ≤ 0 := by simp
    have h3 := natDegree_add_le (X : Polynomial (ZMod 251)) 14
    omega
  have heq : polaron128f_poly = X ^ 17 + (X + 14) := by unfold polaron128f_poly; ring
  constructor
  · rw [heq]
    exact (monic_X_pow 17).add_of_left
      (by rw [degree_eq_natDegree (monic_X_pow 17).ne_zero]; exact degree_le_natDegree.trans_lt (WithBot.coe_lt_coe.mpr hlt))
  · rw [heq, natDegree_add_eq_left_of_natDegree_lt hlt, natDegree_X_pow]

@[expose] public section

/--
**Theorem (`Polaron-128f` Irreducibility, `SPEC.md` §3.2):**
`X^17 + X + 14` is irreducible over `F_251` (pure kernel verification, zero `native_decide`).
-/
theorem polaron128f_poly_irreducible : Irreducible polaron128f_poly := by
  have hmd := polaron128f_poly_monic_deg
  have hr1 := p128f_dvd_r1
  have hr17 : polaron128f_poly ∣ X ^ (251 ^ 17) - X := by
    have hiter := dvd_iterCompose17 p128f_r1 (by decide) hr1 16 p128f_r1 (by decide)
    have heq := eval251_eq_of_eq251 _ _ p128f_chk_r17
    have hs0 : eval251 p128f_s0 = X := by simp [p128f_s0, eval251]
    rw [heq, hs0] at hiter
    have hpow : (X : Polynomial (ZMod 251)) ^ (251 ^ 17) = (X ^ 251) ^ (251 ^ 16) := by
      rw [← pow_mul]; rfl
    rw [hpow]
    exact dvd_pow_chain hr1 hiter
  have hcop1 : IsCoprime polaron128f_poly (X ^ (251 ^ 1) - X) := by
    have hbez_raw := eval251_eq_of_eq251 _ _ p128f_chk_bezout
    rw [eval251_add251, eval251_mul251, eval251_mul251, eval251_add251] at hbez_raw
    have hf_eq : eval251 p128f_f = polaron128f_poly := by
      simp [p128f_f, eval251, polaron128f_poly]
      have h14 : (C 14 : Polynomial (ZMod 251)) = 14 := map_ofNat C 14
      rw [h14]
      ring
    have hnegX : eval251 [0, 250] = -X := by
      simp only [eval251, Nat.cast_zero, map_zero, zero_add, mul_zero, add_zero]
      have h250 : (250 : ZMod 251) = -1 := by decide
      rw [show ((250 : ℕ) : ZMod 251) = -1 from h250, map_neg, map_one]
      ring
    have hone : eval251 [1] = 1 := by simp [eval251]
    rw [hf_eq, hnegX, hone] at hbez_raw
    have hbez : eval251 p128f_u1 * polaron128f_poly +
        eval251 p128f_v1 * (eval251 p128f_r1 - X) = 1 := by
      linear_combination hbez_raw
    rw [pow_one]
    exact isCoprime_of_dvd_sub_and_bezout hr1 hbez
  refine rabin_irreducible (by omega) polaron128f_poly hmd.1 hmd.2 hr17 ?_
  intro p hp hpd
  have hp17 : p = 17 := by
    have hprime17 : Nat.Prime 17 := by norm_num
    exact (hprime17.eq_one_or_self_of_dvd p hpd).resolve_left hp.ne_one
  subst hp17
  rw [show (17 / 17 : ℕ) = 1 by rfl]
  exact hcop1

/-- `K_128f = AdjoinRoot (X^17 + X + 14)` is a `Field` via `AdjoinRoot.instField`. -/
noncomputable instance polaron128f_field : Field (AdjoinRoot polaron128f_poly) :=
  @AdjoinRoot.instField (ZMod 251) _ polaron128f_poly ⟨polaron128f_poly_irreducible⟩

/-- `K_128f` is a finite field of exact cardinality `251^17`. -/
theorem polaron128f_field_card :
    Finite (AdjoinRoot polaron128f_poly) ∧
    ∀ [Fintype (AdjoinRoot polaron128f_poly)],
      Fintype.card (AdjoinRoot polaron128f_poly) = 251 ^ 17 := by
  have h := adjoinRoot_card polaron128f_poly polaron128f_poly_irreducible.ne_zero
  rw [polaron128f_poly_monic_deg.2] at h
  exact h

end

/-! ## Section 3: Base-512 Kronecker Uniqueness & `Polaron-128s` (`X^136 + X^5 + X^3 + X^2 + 1 ∈ F_2[X]`) -/

private theorem poly_eq_of_eval_eq_of_coeff_lt_aux {B : ℕ} (hB : 1 < B) :
    ∀ (N : ℕ) (p q : Polynomial ℕ),
      (∀ i, N ≤ i → p.coeff i = 0 ∧ q.coeff i = 0) →
      (∀ i, p.coeff i < B) → (∀ i, q.coeff i < B) →
      p.eval B = q.eval B → p = q
  | 0, p, q, hN, _, _, _ => by
    ext i
    have := hN i (Nat.zero_le i)
    rw [this.1, this.2]
  | N + 1, p, q, hN, hp, hq, heval => by
    have hp_decomp := Polynomial.divX_mul_X_add p
    have hq_decomp := Polynomial.divX_mul_X_add q
    have hp_ev : p.eval B = p.coeff 0 + B * p.divX.eval B := by
      conv_lhs => rw [← hp_decomp]
      simp [mul_comm, add_comm]
    have hq_ev : q.eval B = q.coeff 0 + B * q.divX.eval B := by
      conv_lhs => rw [← hq_decomp]
      simp [mul_comm, add_comm]
    have hp0 : p.coeff 0 < B := hp 0
    have hq0 : q.coeff 0 < B := hq 0
    have h0 : p.coeff 0 = q.coeff 0 := by
      have h1 : (p.coeff 0 + B * p.divX.eval B) % B = p.coeff 0 := by
        rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hp0]
      have h2 : (q.coeff 0 + B * q.divX.eval B) % B = q.coeff 0 := by
        rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hq0]
      rw [← h1, ← h2, ← hp_ev, ← hq_ev, heval]
    have hdiv_ev : p.divX.eval B = q.divX.eval B := by
      have h1 : (p.coeff 0 + B * p.divX.eval B) / B = p.divX.eval B := by
        rw [Nat.add_mul_div_left _ _ (by omega), Nat.div_eq_of_lt hp0, zero_add]
      have h2 : (q.coeff 0 + B * q.divX.eval B) / B = q.divX.eval B := by
        rw [Nat.add_mul_div_left _ _ (by omega), Nat.div_eq_of_lt hq0, zero_add]
      rw [← h1, ← h2, ← hp_ev, ← hq_ev, heval]
    have hdiv_eq : p.divX = q.divX :=
      poly_eq_of_eval_eq_of_coeff_lt_aux hB N p.divX q.divX
        (fun i hi => by
          simp only [Polynomial.coeff_divX]
          exact hN (i + 1) (by omega))
        (fun i => by rw [Polynomial.coeff_divX]; exact hp (i + 1))
        (fun i => by rw [Polynomial.coeff_divX]; exact hq (i + 1))
        hdiv_ev
    rw [← hp_decomp, ← hq_decomp, hdiv_eq, h0]

private theorem poly_eq_of_eval_eq_of_coeff_lt {B : ℕ} (hB : 1 < B) {p q : Polynomial ℕ}
    (hp : ∀ i, p.coeff i < B) (hq : ∀ i, q.coeff i < B) (heval : p.eval B = q.eval B) : p = q :=
  poly_eq_of_eval_eq_of_coeff_lt_aux hB (max p.natDegree q.natDegree + 1) p q
    (fun i hi => ⟨Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
                  Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)⟩)
    hp hq heval

private noncomputable def polyNatFromBits : Nat → Nat → Polynomial ℕ
  | 0, _ => 0
  | k + 1, n => C (n % 2) + X * polyNatFromBits k (n / 2)

private noncomputable def polyNatFromBase (B : ℕ) : Nat → Nat → Polynomial ℕ
  | 0, _ => 0
  | k + 1, n => C (n % B) + X * polyNatFromBase B k (n / B)

private def bitsToBase512 : Nat → Nat → Nat
  | 0, _ => 0
  | k + 1, n => n % 2 + 512 * bitsToBase512 k (n / 2)

private def allBase512Lt256 : Nat → Nat → Bool
  | 0, n => Nat.beq n 0
  | k + 1, n => decide (n % 512 < 256) && allBase512Lt256 k (n / 512)

private theorem polyNatFromBits_eval_512 :
    ∀ (k n : ℕ), (polyNatFromBits k n).eval 512 = bitsToBase512 k n
  | 0, _ => by simp [polyNatFromBits, bitsToBase512]
  | k + 1, n => by
    simp [polyNatFromBits, bitsToBase512, polyNatFromBits_eval_512 k (n / 2)]

private theorem polyNatFromBits_coeff_le_one :
    ∀ (k n i : ℕ), (polyNatFromBits k n).coeff i ≤ 1
  | 0, _, _ => by simp [polyNatFromBits]
  | k + 1, n, 0 => by
    simp only [polyNatFromBits, coeff_add, coeff_C_zero, coeff_X_mul_zero, add_zero]
    omega
  | k + 1, n, i + 1 => by
    simp only [polyNatFromBits, coeff_add, coeff_C_succ, zero_add, coeff_X_mul]
    exact polyNatFromBits_coeff_le_one k (n / 2) i

private theorem polyNatFromBits_coeff_eq_zero :
    ∀ (k n i : ℕ), k ≤ i → (polyNatFromBits k n).coeff i = 0
  | 0, _, _, _ => by simp [polyNatFromBits]
  | k + 1, n, 0, hi => by omega
  | k + 1, n, i + 1, hi => by
    simp only [polyNatFromBits, coeff_add, coeff_C_succ, zero_add, coeff_X_mul]
    exact polyNatFromBits_coeff_eq_zero k (n / 2) i (by omega)

private theorem polyNatFromBase512_spec :
    ∀ (k n : ℕ), allBase512Lt256 k n = true →
      (polyNatFromBase 512 k n).eval 512 = n ∧ ∀ i, (polyNatFromBase 512 k n).coeff i < 256
  | 0, n, h => by
    simp only [allBase512Lt256, Nat.beq_eq] at h
    subst h
    exact ⟨by simp [polyNatFromBase], fun _ => by simp [polyNatFromBase]⟩
  | k + 1, n, h => by
    simp only [allBase512Lt256, Bool.and_eq_true, decide_eq_true_eq] at h
    have ih := polyNatFromBase512_spec k (n / 512) h.2
    refine ⟨?_, ?_⟩
    · simp only [polyNatFromBase, eval_add, eval_C, eval_mul, eval_X, ih.1]
      have := Nat.div_add_mod n 512
      omega
    · intro i
      cases i with
      | zero =>
        simp only [polyNatFromBase, coeff_add, coeff_C_zero, coeff_X_mul_zero, add_zero]
        exact h.1
      | succ i =>
        simp only [polyNatFromBase, coeff_add, coeff_C_succ, zero_add, coeff_X_mul]
        exact ih.2 i

private theorem mul_bits137_coeff_le (a b i : ℕ) :
    (polyNatFromBits 137 a * polyNatFromBits 137 b).coeff i ≤ 137 := by
  rw [Polynomial.coeff_mul]
  let S := (Finset.antidiagonal i).filter (fun x : ℕ × ℕ => x.1 < 137)
  have hsum_eq : ∑ x ∈ Finset.antidiagonal i,
      (polyNatFromBits 137 a).coeff x.1 * (polyNatFromBits 137 b).coeff x.2 =
      ∑ x ∈ S, (polyNatFromBits 137 a).coeff x.1 * (polyNatFromBits 137 b).coeff x.2 := by
    rw [← Finset.sum_filter_add_sum_filter_not (Finset.antidiagonal i) (fun x : ℕ × ℕ => x.1 < 137)]
    have hzero : ∑ x ∈ (Finset.antidiagonal i).filter (fun x : ℕ × ℕ => ¬ x.1 < 137),
        (polyNatFromBits 137 a).coeff x.1 * (polyNatFromBits 137 b).coeff x.2 = 0 := by
      refine Finset.sum_eq_zero fun x hx => ?_
      simp only [Finset.mem_filter, not_lt] at hx
      rw [polyNatFromBits_coeff_eq_zero 137 a x.1 hx.2, zero_mul]
    rw [hzero, add_zero]
  rw [hsum_eq]
  have hle1 : ∑ x ∈ S, (polyNatFromBits 137 a).coeff x.1 * (polyNatFromBits 137 b).coeff x.2 ≤
      ∑ _x ∈ S, 1 := by
    refine Finset.sum_le_sum fun x _ => ?_
    have h1 := polyNatFromBits_coeff_le_one 137 a x.1
    have h2 := polyNatFromBits_coeff_le_one 137 b x.2
    exact Nat.mul_le_mul h1 h2
  have hcard : S.card ≤ 137 := by
    have hinj : Set.InjOn Prod.fst (S : Set (ℕ × ℕ)) := by
      intro x hx y hy hfst
      simp only [Finset.mem_coe, S, Finset.mem_filter, Finset.mem_antidiagonal] at hx hy
      exact Prod.ext hfst (by omega)
    have himg : S.image Prod.fst ⊆ Finset.range 137 := by
      intro n hn
      simp only [Finset.mem_image, S, Finset.mem_filter] at hn
      rcases hn with ⟨x, hx, rfl⟩
      exact Finset.mem_range.mpr hx.2
    calc S.card = (S.image Prod.fst).card := (Finset.card_image_of_injOn hinj).symm
      _ ≤ (Finset.range 137).card := Finset.card_le_card himg
      _ = 137 := Finset.card_range 137
  calc ∑ x ∈ S, (polyNatFromBits 137 a).coeff x.1 * (polyNatFromBits 137 b).coeff x.2
      ≤ ∑ _x ∈ S, 1 := hle1
    _ = S.card := by simp
    _ ≤ 137 := hcard

private theorem bezout_gf2_of_base512 (u P v rx qNat : ℕ)
    (hq : allBase512Lt256 280 qNat = true)
    (heq : bitsToBase512 137 u * bitsToBase512 137 P + bitsToBase512 137 v * bitsToBase512 137 rx =
      1 + 2 * qNat) :
    (polyNatFromBits 137 u).map (Nat.castRingHom (ZMod 2)) *
        (polyNatFromBits 137 P).map (Nat.castRingHom (ZMod 2)) +
      (polyNatFromBits 137 v).map (Nat.castRingHom (ZMod 2)) *
        (polyNatFromBits 137 rx).map (Nat.castRingHom (ZMod 2)) = 1 := by
  let lhs : Polynomial ℕ :=
    polyNatFromBits 137 u * polyNatFromBits 137 P + polyNatFromBits 137 v * polyNatFromBits 137 rx
  let Q : Polynomial ℕ := polyNatFromBase 512 280 qNat
  let rhs : Polynomial ℕ := 1 + C 2 * Q
  have hQ := polyNatFromBase512_spec 280 qNat hq
  have hlhs_lt : ∀ i, lhs.coeff i < 512 := fun i => by
    simp only [lhs, coeff_add]
    have h1 := mul_bits137_coeff_le u P i
    have h2 := mul_bits137_coeff_le v rx i
    omega
  have hrhs_lt : ∀ i, rhs.coeff i < 512 := fun i => by
    simp only [rhs, Q, coeff_add, coeff_C_mul]
    have hQi := hQ.2 i
    cases i with
    | zero => simp; omega
    | succ i => simp [coeff_one]; omega
  have heval : lhs.eval 512 = rhs.eval 512 := by
    simp only [lhs, rhs, Q, eval_add, eval_mul, eval_one, eval_C,
      polyNatFromBits_eval_512, hQ.1]
    exact heq
  have hpoly : lhs = rhs := poly_eq_of_eval_eq_of_coeff_lt (by omega) hlhs_lt hrhs_lt heval
  have hmap := congrArg (Polynomial.map (Nat.castRingHom (ZMod 2))) hpoly
  simp only [lhs, rhs, Polynomial.map_add, Polynomial.map_mul, Polynomial.map_one,
    Polynomial.map_C] at hmap
  have h2 : (Nat.castRingHom (ZMod 2)) 2 = 0 := by decide
  rw [h2, map_zero, zero_mul, add_zero] at hmap
  exact hmap

-- Single-evaluation `List Bool` squaring evaluator mod `X^136 + X^5 + X^3 + X^2 + 1`.
private def mulTap (b1 b2 b3 b4 b5 : Bool) : List Bool → List Bool
  | [] =>
    [xor (xor b2 b3) b5,
     xor (xor b1 b2) b4,
     xor b1 b3,
     b2,
     b1]
  | true :: bs =>
    xor (xor (xor true b2) b3) b5 :: mulTap true b1 b2 b3 b4 bs
  | false :: bs =>
    xor (xor b2 b3) b5 :: mulTap false b1 b2 b3 b4 bs

private def addB : List Bool → List Bool → List Bool
  | [], ys => ys
  | xs, [] => xs
  | true :: xs, true :: ys => false :: addB xs ys
  | true :: xs, false :: ys => true :: addB xs ys
  | false :: xs, true :: ys => true :: addB xs ys
  | false :: xs, false :: ys => false :: addB xs ys

private def revAcc : List Bool → List Bool → List Bool
  | [], acc => acc
  | true :: xs, acc => revAcc xs (true :: acc)
  | false :: xs, acc => revAcc xs (false :: acc)

private def red136Aux : Nat → List Bool → List Bool → List Bool
  | 0, xs, loRev => addB (revAcc loRev []) (mulTap false false false false false xs)
  | _ + 1, [], loRev => revAcc loRev []
  | n + 1, true :: xs, loRev => red136Aux n xs (true :: loRev)
  | n + 1, false :: xs, loRev => red136Aux n xs (false :: loRev)

private def sqB : List Bool → List Bool
  | [] => []
  | [b] => [b]
  | true :: bs => true :: false :: sqB bs
  | false :: bs => false :: false :: sqB bs

private def sqMod136 (xs : List Bool) : List Bool :=
  red136Aux 136 (red136Aux 136 (sqB xs) []) []

private def iterSqB : Nat → List Bool → List Bool
  | 0, xs => xs
  | n + 1, xs => iterSqB n (sqMod136 xs)

private def natToB : Nat → Nat → List Bool
  | 0, _ => []
  | k + 1, n => (Nat.beq (n % 2) 1) :: natToB k (n / 2)

private def bToNat : List Bool → Nat
  | [] => 0
  | true :: bs => 1 + 2 * bToNat bs
  | false :: bs => 2 * bToNat bs

private noncomputable def b2p : Bool → Polynomial (ZMod 2)
  | true => 1
  | false => 0

private noncomputable def evalB : List Bool → Polynomial (ZMod 2)
  | [] => 0
  | b :: bs => b2p b + X * evalB bs

private theorem zmod2_add_self (p : Polynomial (ZMod 2)) : p + p = 0 :=
  CharTwo.add_self_eq_zero p

private theorem b2p_xor (a b : Bool) : b2p (xor a b) = b2p a + b2p b := by
  cases a <;> cases b <;> simp [b2p]
  exact (zmod2_add_self 1).symm

private theorem evalB_addB (xs ys : List Bool) :
    evalB (addB xs ys) = evalB xs + evalB ys := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp [addB, evalB]
  | cons x xs ih =>
    cases ys with
    | nil => cases x <;> simp [addB, evalB]
    | cons y ys =>
      cases x <;> cases y <;> simp only [addB, evalB, b2p, ih]
      · ring
      · ring
      · ring
      · have h2 : (1 : Polynomial (ZMod 2)) + 1 = 0 := zmod2_add_self 1
        linear_combination -h2

private theorem evalB_sqB (xs : List Bool) :
    evalB (sqB xs) = (evalB xs) ^ 2 := by
  induction xs with
  | nil => simp [sqB, evalB]
  | cons x xs ih =>
    cases xs with
    | nil =>
      cases x <;> simp [sqB, evalB, b2p]
    | cons y ys =>
      have hsq : (b2p x + X * evalB (y :: ys)) ^ 2 =
          (b2p x) ^ 2 + (X * evalB (y :: ys)) ^ 2 := by
        simpa [pow_one] using add_pow_char_pow (b2p x) (X * evalB (y :: ys)) 2 1
      have hbx : (b2p x) ^ 2 = b2p x := by cases x <;> simp [b2p]
      cases x <;> simp only [sqB, evalB, b2p, ih] at hsq hbx ⊢
      · rw [hsq]; ring
      · rw [hsq]; ring

private theorem evalB_mulTap (b1 b2 b3 b4 b5 : Bool) (xs : List Bool) :
    evalB (mulTap b1 b2 b3 b4 b5 xs) =
      (1 + X ^ 2 + X ^ 3 + X ^ 5) * evalB xs
      + b2p b1 * (X + X ^ 2 + X ^ 4)
      + b2p b2 * (1 + X + X ^ 3)
      + b2p b3 * (1 + X ^ 2)
      + b2p b4 * X
      + b2p b5 := by
  induction xs generalizing b1 b2 b3 b4 b5 with
  | nil =>
    simp only [mulTap, evalB, b2p_xor]
    ring
  | cons b0 bs ih =>
    cases b0
    · simp only [mulTap, evalB, b2p_xor, ih]
      have hf : b2p false = 0 := rfl
      rw [hf]
      ring
    · simp only [mulTap, evalB, b2p_xor, ih]
      have ht : b2p true = 1 := rfl
      rw [ht]
      ring

private theorem evalB_append (xs ys : List Bool) :
    evalB (xs ++ ys) = evalB xs + X ^ xs.length * evalB ys := by
  induction xs with
  | nil => simp [evalB]
  | cons b bs ih =>
    simp only [List.cons_append, evalB, List.length_cons, ih, pow_succ']
    ring

private theorem revAcc_eq (xs acc : List Bool) :
    revAcc xs acc = xs.reverse ++ acc := by
  induction xs generalizing acc with
  | nil => simp [revAcc]
  | cons b bs ih =>
    cases b <;> simp [revAcc, ih]

private theorem evalB_red136Aux :
    ∀ (n : ℕ) (xs loRev : List Bool), loRev.length + n = 136 →
      polaron128s_poly ∣ evalB (revAcc loRev xs) - evalB (red136Aux n xs loRev)
  | 0, xs, loRev, hlen => by
    simp only [red136Aux, evalB_addB, evalB_mulTap, revAcc_eq]
    have hrevlen : loRev.reverse.length = 136 := by simp; omega
    rw [evalB_append, hrevlen, List.append_nil]
    simp only [b2p]
    refine ⟨evalB xs, ?_⟩
    unfold polaron128s_poly
    have hneg : ∀ p : Polynomial (ZMod 2), -p = p := fun p => by
      have h2 := zmod2_add_self p
      linear_combination -h2
    have hsub : X ^ 136 - (1 + X ^ 2 + X ^ 3 + X ^ 5 : Polynomial (ZMod 2)) =
        X ^ 136 + X ^ 5 + X ^ 3 + X ^ 2 + 1 := by
      rw [sub_eq_add_neg, hneg]; ring
    linear_combination hsub * evalB xs
  | n + 1, [], loRev, _ => by
    simp [red136Aux]
  | n + 1, true :: xs, loRev, hlen => by
    have hih := evalB_red136Aux n xs (true :: loRev) (by simp; omega)
    simpa [red136Aux, revAcc_eq] using hih
  | n + 1, false :: xs, loRev, hlen => by
    have hih := evalB_red136Aux n xs (false :: loRev) (by simp; omega)
    simpa [red136Aux, revAcc_eq] using hih

private theorem evalB_sqMod136 (xs : List Bool) :
    polaron128s_poly ∣ (evalB xs) ^ 2 - evalB (sqMod136 xs) := by
  unfold sqMod136
  have h1 : polaron128s_poly ∣ evalB (sqB xs) - evalB (red136Aux 136 (sqB xs) []) := by
    simpa [revAcc] using evalB_red136Aux 136 (sqB xs) [] rfl
  have h2 : polaron128s_poly ∣ evalB (red136Aux 136 (sqB xs) []) -
      evalB (red136Aux 136 (red136Aux 136 (sqB xs) []) []) := by
    simpa [revAcc] using evalB_red136Aux 136 (red136Aux 136 (sqB xs) []) [] rfl
  rw [evalB_sqB] at h1
  have heq : (evalB xs) ^ 2 - evalB (red136Aux 136 (red136Aux 136 (sqB xs) []) []) =
      ((evalB xs) ^ 2 - evalB (red136Aux 136 (sqB xs) [])) +
      (evalB (red136Aux 136 (sqB xs) []) - evalB (red136Aux 136 (red136Aux 136 (sqB xs) []) [])) := by ring
  rw [heq]
  exact dvd_add h1 h2

private theorem evalB_iterSqB :
    ∀ (n : ℕ) (xs : List Bool),
      polaron128s_poly ∣ (evalB xs) ^ (2 ^ n) - evalB (iterSqB n xs)
  | 0, xs => by simp [iterSqB]
  | n + 1, xs => by
    simp only [iterSqB]
    have h1 := evalB_sqMod136 xs
    have h2 := evalB_iterSqB n (sqMod136 xs)
    have hpow : (evalB xs) ^ (2 ^ (n + 1)) = ((evalB xs) ^ 2) ^ (2 ^ n) := by
      rw [pow_succ', pow_mul]
    rw [hpow]
    exact dvd_pow_chain h1 h2

private theorem evalB_eq_zero_of_bToNat_zero :
    ∀ (xs : List Bool), bToNat xs = 0 → evalB xs = 0
  | [], _ => rfl
  | true :: xs, h => by simp [bToNat] at h
  | false :: xs, h => by
    simp only [bToNat] at h
    have h0 : bToNat xs = 0 := by omega
    simp [evalB, b2p, evalB_eq_zero_of_bToNat_zero xs h0]

private theorem evalB_eq_of_bToNat_eq :
    ∀ (xs ys : List Bool), bToNat xs = bToNat ys → evalB xs = evalB ys
  | [], ys, h => by
    rw [evalB, evalB_eq_zero_of_bToNat_zero ys h.symm]
  | xs, [], h => by
    rw [evalB, evalB_eq_zero_of_bToNat_zero xs h]
  | x :: xs, y :: ys, h => by
    cases x <;> cases y <;> simp only [bToNat] at h
    · simp only [evalB, b2p, evalB_eq_of_bToNat_eq xs ys (by omega)]
    · omega
    · omega
    · simp only [evalB, b2p, evalB_eq_of_bToNat_eq xs ys (by omega)]

private theorem bToNat_natToB :
    ∀ (k n : ℕ), n < 2 ^ k → bToNat (natToB k n) = n
  | 0, n, hn => by simp [natToB, bToNat]; omega
  | k + 1, n, hn => by
    have ih := bToNat_natToB k (n / 2) (by rw [pow_succ] at hn; omega)
    simp only [natToB]
    by_cases hmod : n % 2 = 1
    · have hbeq : Nat.beq (n % 2) 1 = true := by rw [hmod]; rfl
      rw [hbeq, bToNat, ih]
      omega
    · have h0 : n % 2 = 0 := by omega
      have hbeq : Nat.beq (n % 2) 1 = false := by rw [h0]; rfl
      rw [hbeq, bToNat, ih]
      omega

private theorem evalB_natToB_eq_map_bits :
    ∀ (k n : ℕ), evalB (natToB k n) = (polyNatFromBits k n).map (Nat.castRingHom (ZMod 2))
  | 0, _ => by simp [natToB, evalB, polyNatFromBits]
  | k + 1, n => by
    simp only [natToB, evalB, polyNatFromBits, Polynomial.map_add, Polynomial.map_C,
      Polynomial.map_mul, Polynomial.map_X, evalB_natToB_eq_map_bits k (n / 2)]
    congr 1
    by_cases hmod : n % 2 = 1
    · have hbeq : Nat.beq (n % 2) 1 = true := by rw [hmod]; rfl
      rw [hbeq, hmod]; simp [b2p]
    · have h0 : n % 2 = 0 := by omega
      have hbeq : Nat.beq (n % 2) 1 = false := by rw [h0]; rfl
      rw [hbeq, h0]; simp [b2p]

-- Precomputed `Polaron-128s` Frobenius checkpoints & Base-512 Kronecker Bézout witnesses.
private def p128s_P_nat  : Nat := 2 ^ 136 + 2 ^ 5 + 2 ^ 3 + 2 ^ 2 + 1
private def p128s_c8     : Nat := 0x2d000000000000000000000000000000
private def p128s_c25    : Nat := 0x79ded42afef8cc86c5ac32a8e0f3403f03
private def p128s_c42    : Nat := 0xaa1daa654f77b49275b1e4cf7ee03c6a67
private def p128s_c59    : Nat := 0x29c7c28bc372c218fe19ac87b06abda155
private def p128s_c68    : Nat := 0x7c88ed35c0dc06ebedeee57cb8c5b904e8
private def p128s_c85    : Nat := 0x413aab0dad93eb1974c4928ac3147b8897
private def p128s_c102   : Nat := 0xd34b6cd9b4cf6e072683ade45c9e98488e
private def p128s_c119   : Nat := 0x383baf071cf888020b6a7a4d916ddaae1f

private def p128s_u8     : Nat := 0x182a264c702bebe016dfd9d9aa404fb5
private def p128s_v8     : Nat := 0xe2bc4ba2481a5333b11052a5a38ca57d34
private def p128s_rx8    : Nat := 0x2d000000000000000000000000000002
private def p128s_q8     : Nat :=
  0x1008040201008040201008040401010040401008040201000080201010080201008040201008000201000040200008000201008080201010000401008080201008040201008040202008080401010040201008040201008040001008000201008080002008040201010000401008080201008040201008040201008040201008080201010000401008080203010080401008080202010080402008040001008040201008040201008040201008040201008040201008040201008040201000040001008040401010080402008080401010080402008040200000000200008040202008040401010080402010080402008080201010040402008080201008080202008040201010000201000040000008000201008080402010080401010040401008040000

private def p128s_u68    : Nat := 0x13b3279ca3c064a41214890b7bdeafebab
private def p128s_v68    : Nat := 0x6a4d40a08af67154f25b0fe1a789b87003
private def p128s_rx68   : Nat := 0x7c88ed35c0dc06ebedeee57cb8c5b904ea
private def p128s_q68    : Nat :=
  0x10080404020100404020080404030080806030100c06030100806020200c08030180c0a030200c06040181008050201c0a06028140a05018140c05030140e08038180c07038180e0905020180804824120805020160b04828160c05828100d0502c160d0682c1a0d05834180d0683416100604020110783c1c0d07830220e08044241109040200f088401c0e08844241109844220f088441e13088442813090441e100903c1e0e080401e1109844220f07040200e060401e120703c1c0f07034180f0803c1c0e0783c160b060301a0b058341a0a06028180c0582412090502c1409050241007050200c080302410080401c0e050381c0a05028140a06040140807028180c05028100a040201406040181006040180c08040200c0603010080401010080202010080401010040200

set_option maxRecDepth 4096 in
private theorem p128s_chk_0_8    : bToNat (iterSqB  8 (natToB 136 2)) = p128s_c8 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_8_25   : bToNat (iterSqB 17 (natToB 136 p128s_c8)) = p128s_c25 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_25_42  : bToNat (iterSqB 17 (natToB 136 p128s_c25)) = p128s_c42 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_42_59  : bToNat (iterSqB 17 (natToB 136 p128s_c42)) = p128s_c59 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_59_68  : bToNat (iterSqB  9 (natToB 136 p128s_c59)) = p128s_c68 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_68_85  : bToNat (iterSqB 17 (natToB 136 p128s_c68)) = p128s_c85 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_85_102 : bToNat (iterSqB 17 (natToB 136 p128s_c85)) = p128s_c102 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_102_119 : bToNat (iterSqB 17 (natToB 136 p128s_c102)) = p128s_c119 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_119_136 : bToNat (iterSqB 17 (natToB 136 p128s_c119)) = 2 := rfl

set_option maxRecDepth 4096 in
private theorem p128s_chk_q8_lt  : allBase512Lt256 280 p128s_q8 = true := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_bez8   :
    bitsToBase512 137 p128s_u8 * bitsToBase512 137 p128s_P_nat +
      bitsToBase512 137 p128s_v8 * bitsToBase512 137 p128s_rx8 = 1 + 2 * p128s_q8 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_q68_lt : allBase512Lt256 280 p128s_q68 = true := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_bez68  :
    bitsToBase512 137 p128s_u68 * bitsToBase512 137 p128s_P_nat +
      bitsToBase512 137 p128s_v68 * bitsToBase512 137 p128s_rx68 = 1 + 2 * p128s_q68 := rfl

private theorem p128s_step_dvd {k1 k2 k3 a b : ℕ} (hk : k1 + k2 = k3) (hb : b < 2 ^ 136)
    (hprev : polaron128s_poly ∣ X ^ (2 ^ k1) - evalB (natToB 136 a))
    (hchk : bToNat (iterSqB k2 (natToB 136 a)) = b) :
    polaron128s_poly ∣ X ^ (2 ^ k3) - evalB (natToB 136 b) := by
  subst hk
  have hsq := evalB_iterSqB k2 (natToB 136 a)
  have heq : evalB (iterSqB k2 (natToB 136 a)) = evalB (natToB 136 b) := by
    apply evalB_eq_of_bToNat_eq
    rw [hchk, bToNat_natToB 136 b hb]
  rw [heq] at hsq
  have hpow : (X : Polynomial (ZMod 2)) ^ (2 ^ (k1 + k2)) = (X ^ (2 ^ k1)) ^ (2 ^ k2) := by
    rw [pow_add, pow_mul]
  rw [hpow]
  exact dvd_pow_chain hprev hsq

private theorem p128s_eval_X : evalB (natToB 136 2) = X := by
  have h1 : bToNat (natToB 136 2) = bToNat [false, true] := by
    rw [bToNat_natToB 136 2 (by norm_num)]; rfl
  rw [evalB_eq_of_bToNat_eq _ _ h1]
  simp [evalB, b2p]

set_option maxRecDepth 4096 in
private theorem p128s_eval_P :
    (polyNatFromBits 137 p128s_P_nat).map (Nat.castRingHom (ZMod 2)) = polaron128s_poly := by
  rw [← evalB_natToB_eq_map_bits]
  let pList : List Bool :=
    [true, false, true, true, false, true] ++ List.replicate 130 false ++ [true]
  have h1 : bToNat (natToB 137 p128s_P_nat) = bToNat pList := by
    rw [bToNat_natToB 137 p128s_P_nat (by unfold p128s_P_nat; norm_num)]
    rfl
  rw [evalB_eq_of_bToNat_eq _ _ h1]
  have hrep : ∀ n : ℕ, evalB (List.replicate n false) = 0 := fun n => by
    induction n with
    | zero => rfl
    | succ n ih => simp [List.replicate_succ, evalB, b2p, ih]
  simp only [pList, evalB_append, hrep, List.length_append, List.length_replicate,
    List.length_cons, List.length_nil]
  simp only [evalB, b2p]
  unfold polaron128s_poly
  ring

private theorem p128s_eval_rx (r rx : ℕ) (hrx : rx < 2 ^ 136)
    (hchk : bToNat (addB (natToB 136 r) [false, true]) = rx) :
    (polyNatFromBits 137 rx).map (Nat.castRingHom (ZMod 2)) = evalB (natToB 136 r) - X := by
  rw [← evalB_natToB_eq_map_bits]
  have h1 : bToNat (natToB 137 rx) = bToNat (addB (natToB 136 r) [false, true]) := by
    rw [bToNat_natToB 137 rx (by omega), hchk]
  rw [evalB_eq_of_bToNat_eq _ _ h1, evalB_addB]
  have hX : evalB [false, true] = X := by simp [evalB, b2p]
  rw [hX]
  have hneg : -X = (X : Polynomial (ZMod 2)) := by
    have h2 := zmod2_add_self (X : Polynomial (ZMod 2))
    linear_combination -h2
  rw [sub_eq_add_neg, hneg]

set_option maxRecDepth 4096 in
private theorem p128s_chk_rx8 : bToNat (addB (natToB 136 p128s_c8) [false, true]) = p128s_rx8 := rfl
set_option maxRecDepth 4096 in
private theorem p128s_chk_rx68 : bToNat (addB (natToB 136 p128s_c68) [false, true]) = p128s_rx68 := rfl

private theorem polaron128s_poly_monic_deg :
    polaron128s_poly.Monic ∧ polaron128s_poly.natDegree = 136 := by
  have hlt : (X ^ 5 + X ^ 3 + X ^ 2 + 1 : Polynomial (ZMod 2)).natDegree <
      (X ^ 136 : Polynomial (ZMod 2)).natDegree := by
    rw [natDegree_X_pow]
    have h5 : (X ^ 5 : Polynomial (ZMod 2)).natDegree ≤ 5 := by simp
    have h3 : (X ^ 3 : Polynomial (ZMod 2)).natDegree ≤ 3 := by simp
    have h2 : (X ^ 2 : Polynomial (ZMod 2)).natDegree ≤ 2 := by simp
    have h1 : (1 : Polynomial (ZMod 2)).natDegree ≤ 0 := by simp
    have ha := natDegree_add_le (X ^ 5 + X ^ 3 + X ^ 2 : Polynomial (ZMod 2)) 1
    have hb := natDegree_add_le (X ^ 5 + X ^ 3 : Polynomial (ZMod 2)) (X ^ 2)
    have hc := natDegree_add_le (X ^ 5 : Polynomial (ZMod 2)) (X ^ 3)
    omega
  have heq : polaron128s_poly = X ^ 136 + (X ^ 5 + X ^ 3 + X ^ 2 + 1) := by
    unfold polaron128s_poly; ring
  constructor
  · rw [heq]
    exact (monic_X_pow 136).add_of_left
      (by rw [degree_eq_natDegree (monic_X_pow 136).ne_zero]; exact degree_le_natDegree.trans_lt (WithBot.coe_lt_coe.mpr hlt))
  · rw [heq, natDegree_add_eq_left_of_natDegree_lt hlt, natDegree_X_pow]

@[expose] public section

/--
**Theorem (`Polaron-128s` Irreducibility, `SPEC.md` §4.2):**
`X^136 + X^5 + X^3 + X^2 + 1` is irreducible over `F_2` (pure kernel verification, zero `native_decide`).
-/
theorem polaron128s_poly_irreducible : Irreducible polaron128s_poly := by
  have hmd := polaron128s_poly_monic_deg
  have h0 : polaron128s_poly ∣ X ^ (2 ^ 0) - evalB (natToB 136 2) := by
    rw [p128s_eval_X]; simp
  have h8 : polaron128s_poly ∣ X ^ (2 ^ 8) - evalB (natToB 136 p128s_c8) :=
    p128s_step_dvd rfl (by unfold p128s_c8; norm_num) h0 p128s_chk_0_8
  have h25 : polaron128s_poly ∣ X ^ (2 ^ 25) - evalB (natToB 136 p128s_c25) :=
    p128s_step_dvd rfl (by unfold p128s_c25; norm_num) h8 p128s_chk_8_25
  have h42 : polaron128s_poly ∣ X ^ (2 ^ 42) - evalB (natToB 136 p128s_c42) :=
    p128s_step_dvd rfl (by unfold p128s_c42; norm_num) h25 p128s_chk_25_42
  have h59 : polaron128s_poly ∣ X ^ (2 ^ 59) - evalB (natToB 136 p128s_c59) :=
    p128s_step_dvd rfl (by unfold p128s_c59; norm_num) h42 p128s_chk_42_59
  have h68 : polaron128s_poly ∣ X ^ (2 ^ 68) - evalB (natToB 136 p128s_c68) :=
    p128s_step_dvd rfl (by unfold p128s_c68; norm_num) h59 p128s_chk_59_68
  have h85 : polaron128s_poly ∣ X ^ (2 ^ 85) - evalB (natToB 136 p128s_c85) :=
    p128s_step_dvd rfl (by unfold p128s_c85; norm_num) h68 p128s_chk_68_85
  have h102 : polaron128s_poly ∣ X ^ (2 ^ 102) - evalB (natToB 136 p128s_c102) :=
    p128s_step_dvd rfl (by unfold p128s_c102; norm_num) h85 p128s_chk_85_102
  have h119 : polaron128s_poly ∣ X ^ (2 ^ 119) - evalB (natToB 136 p128s_c119) :=
    p128s_step_dvd rfl (by unfold p128s_c119; norm_num) h102 p128s_chk_102_119
  have h136 : polaron128s_poly ∣ X ^ (2 ^ 136) - X := by
    have h := p128s_step_dvd (k3 := 136) rfl (by norm_num) h119 p128s_chk_119_136
    rwa [p128s_eval_X] at h
  have hcop8 : IsCoprime polaron128s_poly (X ^ (2 ^ 8) - X) := by
    have hbez := bezout_gf2_of_base512 p128s_u8 p128s_P_nat p128s_v8 p128s_rx8 p128s_q8
      p128s_chk_q8_lt p128s_chk_bez8
    rw [p128s_eval_P,
      p128s_eval_rx p128s_c8 p128s_rx8 (by unfold p128s_rx8; norm_num) p128s_chk_rx8] at hbez
    exact isCoprime_of_dvd_sub_and_bezout h8 hbez
  have hcop68 : IsCoprime polaron128s_poly (X ^ (2 ^ 68) - X) := by
    have hbez := bezout_gf2_of_base512 p128s_u68 p128s_P_nat p128s_v68 p128s_rx68 p128s_q68
      p128s_chk_q68_lt p128s_chk_bez68
    rw [p128s_eval_P,
      p128s_eval_rx p128s_c68 p128s_rx68 (by unfold p128s_rx68; norm_num) p128s_chk_rx68] at hbez
    exact isCoprime_of_dvd_sub_and_bezout h68 hbez
  refine rabin_irreducible (by omega) polaron128s_poly hmd.1 hmd.2 h136 ?_
  intro p hp hpd
  have h136_fac : p ∣ 2 ^ 3 * 17 := by simpa using hpd
  rcases hp.dvd_mul.mp h136_fac with hp8 | hp17
  · have hp2 : p = 2 := by
      have := hp.dvd_of_dvd_pow hp8
      exact (Nat.prime_two.eq_one_or_self_of_dvd p this).resolve_left hp.ne_one
    subst hp2
    rw [show (136 / 2 : ℕ) = 68 by rfl]
    exact hcop68
  · have hp17' : p = 17 := by
      have hprime17 : Nat.Prime 17 := by norm_num
      exact (hprime17.eq_one_or_self_of_dvd p hp17).resolve_left hp.ne_one
    subst hp17'
    rw [show (136 / 17 : ℕ) = 8 by rfl]
    exact hcop8

/-- `K_128s = AdjoinRoot (X^136 + X^5 + X^3 + X^2 + 1)` is a `Field` via `AdjoinRoot.instField`. -/
noncomputable instance polaron128s_field : Field (AdjoinRoot polaron128s_poly) :=
  @AdjoinRoot.instField (ZMod 2) _ polaron128s_poly ⟨polaron128s_poly_irreducible⟩

/-- `K_128s` is a finite field of exact cardinality `2^136`. -/
theorem polaron128s_field_card :
    Finite (AdjoinRoot polaron128s_poly) ∧
    ∀ [Fintype (AdjoinRoot polaron128s_poly)],
      Fintype.card (AdjoinRoot polaron128s_poly) = 2 ^ 136 := by
  have h := adjoinRoot_card polaron128s_poly polaron128s_poly_irreducible.ne_zero
  rw [polaron128s_poly_monic_deg.2] at h
  exact h

end

end PolaronFormal.Fields
