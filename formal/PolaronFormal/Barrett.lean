module

/-!
# Exact Bit-Level Verification of C99 Constant-Time Barrett Reduction (`c/src/polaron128f.c`)

Machine-checks the exact `UInt32` / `UInt64` modular arithmetic routines in
`c/src/polaron128f.c` (`ct_mod251_u32`, `ct_add251`, `ct_sub251`) and proves
that `ct_mod251_u32` equals `x % 251` across the **entire** `uint32_t` domain
(`0 ≤ x < 2^32`), with zero overflow in `Polaron-128f` dot-product and GGM
leaf accumulation loops.
-/

namespace PolaronFormal.Barrett

@[expose] public section

/-- Exact Lean model of `ct_mod251_u32` in `c/src/polaron128f.c:74-80`. -/
def ct_mod251_u32 (x : UInt32) : UInt32 :=
  let q : UInt32 := ((x.toUInt64 * 17111423) >>> 32).toUInt32
  let r : UInt32 := x - q * 251
  let sub : UInt32 := r - 251
  let mask_ge : UInt32 := (sub >>> 31) - 1
  r - ((251 : UInt32) &&& mask_ge)

/-- Exact Lean model of `ct_add251` in `c/src/polaron128f.c:82-87`. -/
def ct_add251 (a b : UInt32) : UInt32 :=
  let s : UInt32 := a + b
  let sub : UInt32 := s - 251
  let mask_ge : UInt32 := (sub >>> 31) - 1
  s - ((251 : UInt32) &&& mask_ge)

/-- Exact Lean model of `ct_sub251` in `c/src/polaron128f.c:89-94`. -/
def ct_sub251 (a b : UInt32) : UInt32 :=
  let d : UInt32 := a + 251 - b
  let sub : UInt32 := d - 251
  let mask_ge : UInt32 := (sub >>> 31) - 1
  d - ((251 : UInt32) &&& mask_ge)

end

/-- Core algebraic invariant for the branchless conditional subtraction `r - (251 & mask_ge)`. -/
private theorem branchless_sub251 (r : UInt32) (hr : r.toNat < 502) :
    (r - ((251 : UInt32) &&& (((r - 251) >>> 31) - 1))).toNat =
      if r.toNat < 251 then r.toNat else r.toNat - 251 := by
  have hlt : r.toNat < 2 ^ 32 := r.toBitVec.isLt
  have h251 : (251 : UInt32).toNat = 251 := rfl
  have h31 : (31 : UInt32).toNat % 32 = 31 := rfl
  by_cases h : r.toNat < 251
  · -- When r < 251: sub = r - 251 wraps to [2^32 - 251, 2^32 - 1], so sub >>> 31 = 1, mask_ge = 0.
    have hsub : (r - 251).toNat = r.toNat + 2 ^ 32 - 251 := by
      rw [UInt32.toNat_sub, h251]
      omega
    have hsh : ((r - 251) >>> 31).toNat = 1 := by
      rw [UInt32.toNat_shiftRight, h31, Nat.shiftRight_eq_div_pow]
      omega
    have hmask : (((r - 251) >>> 31) - 1) = 0 := by
      apply UInt32.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      change (((r - 251) >>> 31) - 1).toNat = 0
      have h1 : (1 : UInt32).toNat = 1 := rfl
      rw [UInt32.toNat_sub, h1]
      omega
    have hand0 : ((251 : UInt32) &&& 0) = 0 := by decide
    have hr0 : (r - 0).toNat = r.toNat := by simp
    rw [hmask, hand0, hr0]
    simp [h]
  · -- When 251 ≤ r < 502: sub = r - 251 ∈ [0, 250], so sub >>> 31 = 0, mask_ge = 0xFFFFFFFF.
    have hsub : (r - 251).toNat = r.toNat - 251 := by
      rw [UInt32.toNat_sub, h251]
      omega
    have hsh : ((r - 251) >>> 31).toNat = 0 := by
      rw [UInt32.toNat_shiftRight, h31, Nat.shiftRight_eq_div_pow]
      omega
    have hsh0 : ((r - 251) >>> 31) = 0 := by
      apply UInt32.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      exact hsh
    have hand : ((251 : UInt32) &&& ((0 : UInt32) - 1)) = 251 := by decide
    rw [hsh0, hand]
    simp only [h, ↓reduceIte]
    exact hsub

@[expose] public section

/--
**Theorem (Exact C99 Barrett Correctness):**
For **every** unsigned 32-bit integer `x : UInt32` (`0 ≤ x < 2^32`),
`ct_mod251_u32 x` computes `x % 251` with zero error and zero branches.
-/
theorem ct_mod251_u32_correct (x : UInt32) :
    (ct_mod251_u32 x).toNat = x.toNat % 251 := by
  unfold ct_mod251_u32
  dsimp only
  let q : UInt32 := ((x.toUInt64 * 17111423) >>> 32).toUInt32
  let r : UInt32 := x - q * 251
  change (r - ((251 : UInt32) &&& (((r - 251) >>> 31) - 1))).toNat = x.toNat % 251
  have hx : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  have hq_nat : q.toNat = (x.toNat * 17111423) / 2 ^ 32 := by
    have hmul : (x.toUInt64 * 17111423).toNat = x.toNat * 17111423 := by
      rw [UInt64.toNat_mul, UInt32.toNat_toUInt64]
      have : (17111423 : UInt64).toNat = 17111423 := rfl
      rw [this]
      exact Nat.mod_eq_of_lt (by omega)
    have hsh : ((x.toUInt64 * 17111423) >>> 32).toNat = (x.toNat * 17111423) / 2 ^ 32 := by
      rw [UInt64.toNat_shiftRight]
      have : (32 : UInt64).toNat % 64 = 32 := rfl
      rw [this, hmul, Nat.shiftRight_eq_div_pow]
    have hq_lt : (x.toNat * 17111423) / 2 ^ 32 < 2 ^ 32 := by omega
    change ((x.toUInt64 * 17111423) >>> 32).toUInt32.toNat = _
    rw [UInt64.toNat_toUInt32, hsh]
    exact Nat.mod_eq_of_lt hq_lt
  have hq251_le : q.toNat * 251 ≤ x.toNat := by omega
  have hq251_u32 : (q * 251).toNat = q.toNat * 251 := by
    rw [UInt32.toNat_mul]
    have : (251 : UInt32).toNat = 251 := rfl
    rw [this]
    exact Nat.mod_eq_of_lt (by omega)
  have hr_nat : r.toNat = x.toNat - q.toNat * 251 := by
    change (x - q * 251).toNat = _
    rw [UInt32.toNat_sub, hq251_u32]
    omega
  have hr_lt : r.toNat < 502 := by omega
  rw [branchless_sub251 r hr_lt]
  split <;> omega

/-- Exact correctness of `ct_add251` for canonical `F_251` elements. -/
theorem ct_add251_correct (a b : UInt32) (ha : a.toNat < 251) (hb : b.toNat < 251) :
    (ct_add251 a b).toNat = (a.toNat + b.toNat) % 251 := by
  unfold ct_add251
  dsimp only
  have hs : (a + b).toNat = a.toNat + b.toNat := by
    rw [UInt32.toNat_add]
    exact Nat.mod_eq_of_lt (by omega)
  have hlt : (a + b).toNat < 502 := by omega
  rw [branchless_sub251 (a + b) hlt]
  split <;> omega

/-- Exact correctness of `ct_sub251` for canonical `F_251` elements. -/
theorem ct_sub251_correct (a b : UInt32) (ha : a.toNat < 251) (hb : b.toNat < 251) :
    (ct_sub251 a b).toNat = (a.toNat + 251 - b.toNat) % 251 := by
  unfold ct_sub251
  dsimp only
  have hd : (a + 251 - b).toNat = a.toNat + 251 - b.toNat := by
    have h1 : (a + 251).toNat = a.toNat + 251 := by
      rw [UInt32.toNat_add]
      have : (251 : UInt32).toNat = 251 := rfl
      rw [this]
      exact Nat.mod_eq_of_lt (by omega)
    rw [UInt32.toNat_sub, h1]
    omega
  have hlt : (a + 251 - b).toNat < 502 := by omega
  rw [branchless_sub251 (a + 251 - b) hlt]
  split <;> omega

/-- Polaron-128f dot-product (1596 terms ≤ 250²) and leaf-accumulation (250 terms ≤ 250²)
    never overflow signed `int32_t` or `uint32_t`. -/
theorem polaron128f_accumulators_no_overflow :
    1596 * 250 * 250 < 2 ^ 31 ∧ 250 * 250 * 250 < 2 ^ 31 := by
  omega

end

end PolaronFormal.Barrett
