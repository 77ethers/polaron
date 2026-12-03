module

public import PolaronFormal.Fields
public import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Tactic

/-!
# Exact Bit-Level Verification of C99 Constant-Time `GF(2^136)` Arithmetic (`c/src/gf2_136.c`)

Machine-checks the exact `UInt32` / `UInt64` constant-time portable C99 binary extension
field implementation in `c/src/gf2_136.h` and `c/src/gf2_136.c` against Mathlib's quotient
field `AdjoinRoot PolaronFormal.Fields.polaron128s_poly` (`F_2[X] / (X^136 + X^5 + X^3 + X^2 + 1)`),
with **zero `sorry`**, **zero `native_decide`**, and only standard Lean axioms:

1. `bmul32_correct`: Exactness of the 4-bit-spaced integer-multiply carryless product
   (`c/src/gf2_136.c:13-33`), proved via base-16 no-carry-across-nibbles digit extraction.
2. `clmul64_ct_correct`: Exactness of 3-way Karatsuba 64×64 → 128 carryless multiplication
   (`c/src/gf2_136.c:36-44`).
3. `spread32_correct`: Exactness of the 5-step bit-spreading squarer (`c/src/gf2_136.c:47-55`).
4. `reduce_271_correct`: Unconditional exactness of the 2-step reduction modulo
   `X^136 + X^5 + X^3 + X^2 + 1` across **all** 320-bit 5-limb inputs `(p0, p1, p2, p3, p4)`
   (`c/src/gf2_136.c:57-78`), plus canonical output bound `hi.toNat < 256`.
5. `gf2_136_add_correct`: Exactness and canonical bound for `gf2_136_add` (`c/src/gf2_136.h:23-29`).
6. `gf2_136_mul_portable_correct`: Exactness of 3-limb Karatsuba multiplication + reduction
   (`c/src/gf2_136.c:80-113`) with zero preconditions on inputs.
7. `gf2_136_sq_portable_correct`: Exactness of bit-spread squaring + reduction
   (`c/src/gf2_136.c:115-122`) with zero preconditions on inputs.
8. `gf2_136_inner_prod_correct`: Exactness of deferred 5-limb XOR accumulation + single final
   reduction (`c/src/gf2_136.c:164-174`) for arbitrary-length lists of pairs.
-/

namespace PolaronFormal

@[expose] public section

/-- Exact Lean model of `typedef struct { uint64_t lo, mid, hi; } gf2_136;` (`c/src/gf2_136.h:17-21`). -/
structure GF2_136 where
  lo  : UInt64
  mid : UInt64
  hi  : UInt64
  deriving DecidableEq, Repr

end

namespace GF2_136

open Polynomial

@[expose] public section

/-! ## Section 1: Exact Line-for-Line C99 Models (`c/src/gf2_136.h`, `c/src/gf2_136.c`) -/

/-- Exact Lean model of `gf2_136_add` (`c/src/gf2_136.h:23-29`). -/
def gf2_136_add (a b : GF2_136) : GF2_136 :=
  { lo  := a.lo ^^^ b.lo
    mid := a.mid ^^^ b.mid
    hi  := (a.hi ^^^ b.hi) &&& 0xFF }

/-- Exact Lean model of `bmul32` (`c/src/gf2_136.c:13-33`). -/
def bmul32 (x y : UInt32) : UInt64 :=
  let M : UInt64 := 0x1111111111111111
  let a0 : UInt64 := (x &&& 0x11111111).toUInt64
  let a1 : UInt64 := ((x >>> 1) &&& 0x11111111).toUInt64
  let a2 : UInt64 := ((x >>> 2) &&& 0x11111111).toUInt64
  let a3 : UInt64 := ((x >>> 3) &&& 0x11111111).toUInt64
  let b0 : UInt64 := (y &&& 0x11111111).toUInt64
  let b1 : UInt64 := ((y >>> 1) &&& 0x11111111).toUInt64
  let b2 : UInt64 := ((y >>> 2) &&& 0x11111111).toUInt64
  let b3 : UInt64 := ((y >>> 3) &&& 0x11111111).toUInt64
  let z0 : UInt64 := (a0 * b0) &&& M
  let z1 : UInt64 := ((a0 * b1) ^^^ (a1 * b0)) &&& M
  let z2 : UInt64 := ((a0 * b2) ^^^ (a1 * b1) ^^^ (a2 * b0)) &&& M
  let z3 : UInt64 := ((a0 * b3) ^^^ (a1 * b2) ^^^ (a2 * b1) ^^^ (a3 * b0)) &&& M
  let z4 : UInt64 := ((a1 * b3) ^^^ (a2 * b2) ^^^ (a3 * b1)) &&& M
  let z5 : UInt64 := ((a2 * b3) ^^^ (a3 * b2)) &&& M
  let z6 : UInt64 := (a3 * b3) &&& M
  z0 ^^^ (z1 <<< 1) ^^^ (z2 <<< 2) ^^^ (z3 <<< 3) ^^^ (z4 <<< 4) ^^^ (z5 <<< 5) ^^^ (z6 <<< 6)

/-- Exact Lean model of `clmul64_ct` (`c/src/gf2_136.c:36-44`). -/
def clmul64_ct (x y : UInt64) : UInt64 × UInt64 :=
  let x0 : UInt32 := x.toUInt32
  let x1 : UInt32 := (x >>> 32).toUInt32
  let y0 : UInt32 := y.toUInt32
  let y1 : UInt32 := (y >>> 32).toUInt32
  let m0 : UInt64 := bmul32 x0 y0
  let m2 : UInt64 := bmul32 x1 y1
  let m1 : UInt64 := bmul32 (x0 ^^^ x1) (y0 ^^^ y1) ^^^ m0 ^^^ m2
  (m0 ^^^ (m1 <<< 32), m2 ^^^ (m1 >>> 32))

/-- Exact Lean model of `spread32` (`c/src/gf2_136.c:47-55`). -/
def spread32 (v : UInt32) : UInt64 :=
  let x : UInt64 := v.toUInt64
  let x : UInt64 := (x ||| (x <<< 16)) &&& 0x0000FFFF0000FFFF
  let x : UInt64 := (x ||| (x <<< 8))  &&& 0x00FF00FF00FF00FF
  let x : UInt64 := (x ||| (x <<< 4))  &&& 0x0F0F0F0F0F0F0F0F
  let x : UInt64 := (x ||| (x <<< 2))  &&& 0x3333333333333333
  let x : UInt64 := (x ||| (x <<< 1))  &&& 0x5555555555555555
  x

/-- Exact Lean model of `reduce_271_portable` (`c/src/gf2_136.c:57-78`). -/
def reduce_271_portable (p0 p1 p2 p3 p4 : UInt64) : GF2_136 :=
  let h0 : UInt64 := (p2 >>> 8) ||| (p3 <<< 56)
  let h1 : UInt64 := (p3 >>> 8) ||| (p4 <<< 56)
  let h2 : UInt64 := p4 >>> 8
  let f0 : UInt64 := h0 ^^^ (h0 <<< 2) ^^^ (h0 <<< 3) ^^^ (h0 <<< 5)
  let f1 : UInt64 := h1 ^^^ (h1 <<< 2) ^^^ (h1 <<< 3) ^^^ (h1 <<< 5)
                        ^^^ (h0 >>> 62) ^^^ (h0 >>> 61) ^^^ (h0 >>> 59)
  let f2 : UInt64 := h2 ^^^ (h2 <<< 2) ^^^ (h2 <<< 3) ^^^ (h2 <<< 5)
                        ^^^ (h1 >>> 62) ^^^ (h1 >>> 61) ^^^ (h1 >>> 59)
  let top : UInt64 := f2 >>> 8
  let f0 : UInt64 := f0 ^^^ (top ^^^ (top <<< 2) ^^^ (top <<< 3) ^^^ (top <<< 5))
  { lo  := p0 ^^^ f0
    mid := p1 ^^^ f1
    hi  := (p2 ^^^ f2) &&& 0xFF }

/-- Exact Lean model of `mul_unreduced_portable` (`c/src/gf2_136.c:80-107`). -/
def mul_unreduced_portable (a b : GF2_136) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
  let a0 : UInt64 := a.lo
  let a1 : UInt64 := a.mid
  let a2 : UInt64 := a.hi &&& 0xFF
  let b0 : UInt64 := b.lo
  let b1 : UInt64 := b.mid
  let b2 : UInt64 := b.hi &&& 0xFF
  let (m0_l,  m0_h)  := clmul64_ct a0 b0
  let (m1_l,  m1_h)  := clmul64_ct a1 b1
  let (m2_l,  m2_h)  := clmul64_ct a2 b2
  let (m01_l, m01_h) := clmul64_ct (a0 ^^^ a1) (b0 ^^^ b1)
  let (m02_l, m02_h) := clmul64_ct (a0 ^^^ a2) (b0 ^^^ b2)
  let (m12_l, m12_h) := clmul64_ct (a1 ^^^ a2) (b1 ^^^ b2)
  let t1_l : UInt64 := m01_l ^^^ m0_l ^^^ m1_l
  let t1_h : UInt64 := m01_h ^^^ m0_h ^^^ m1_h
  let t2_l : UInt64 := m02_l ^^^ m0_l ^^^ m2_l ^^^ m1_l
  let t2_h : UInt64 := m02_h ^^^ m0_h ^^^ m2_h ^^^ m1_h
  let t3_l : UInt64 := m12_l ^^^ m1_l ^^^ m2_l
  let t3_h : UInt64 := m12_h ^^^ m1_h ^^^ m2_h
  (m0_l, m0_h ^^^ t1_l, t1_h ^^^ t2_l, t2_h ^^^ t3_l, t3_h ^^^ m2_l)

/-- Exact Lean model of `gf2_136_mul_portable` (`c/src/gf2_136.c:109-113`). -/
def gf2_136_mul_portable (a b : GF2_136) : GF2_136 :=
  let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
  reduce_271_portable p0 p1 p2 p3 p4

/-- Exact Lean model of `gf2_136_sq_portable` (`c/src/gf2_136.c:115-122`). -/
def gf2_136_sq_portable (a : GF2_136) : GF2_136 :=
  let p0 : UInt64 := spread32 a.lo.toUInt32
  let p1 : UInt64 := spread32 (a.lo >>> 32).toUInt32
  let p2 : UInt64 := spread32 a.mid.toUInt32
  let p3 : UInt64 := spread32 (a.mid >>> 32).toUInt32
  let p4 : UInt64 := spread32 (a.hi &&& 0xFF).toUInt32
  reduce_271_portable p0 p1 p2 p3 p4

/-- Exact Lean model of the deferred 5-limb XOR accumulation + final reduction in
    `gf2_136_inner_prod` (`c/src/gf2_136.c:164-174`). -/
def gf2_136_inner_prod_portable (pairs : List (GF2_136 × GF2_136)) : GF2_136 :=
  let (acc0, acc1, acc2, acc3, acc4) :=
    pairs.foldl
      (fun (acc0, acc1, acc2, acc3, acc4) (a, b) =>
        let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
        (acc0 ^^^ p0, acc1 ^^^ p1, acc2 ^^^ p2, acc3 ^^^ p3, acc4 ^^^ p4))
      (0, 0, 0, 0, 0)
  reduce_271_portable acc0 acc1 acc2 acc3 acc4

/-! ## Section 2: Polynomial and Quotient-Field Interpretations -/

/-- Interpret the lowest `n` bits of `val` as a polynomial in `F_2[X]`. -/
noncomputable def polyOfBits (n : Nat) (val : Nat) : Polynomial (ZMod 2) :=
  ∑ k ∈ Finset.range n, if val.testBit k then X ^ k else 0

/-- Interpret five 64-bit limbs `(p0, p1, p2, p3, p4)` as a polynomial of degree `< 320` in `F_2[X]`. -/
noncomputable def polyOf5 (p0 p1 p2 p3 p4 : UInt64) : Polynomial (ZMod 2) :=
  polyOfBits 64 p0.toNat +
  X ^ 64  * polyOfBits 64 p1.toNat +
  X ^ 128 * polyOfBits 64 p2.toNat +
  X ^ 192 * polyOfBits 64 p3.toNat +
  X ^ 256 * polyOfBits 64 p4.toNat

/-- Interpret a `GF2_136` struct (masking `hi` to 8 bits, matching C99) as a polynomial in `F_2[X]`. -/
noncomputable def toPoly (a : GF2_136) : Polynomial (ZMod 2) :=
  polyOfBits 64 a.lo.toNat +
  X ^ 64  * polyOfBits 64 a.mid.toNat +
  X ^ 128 * polyOfBits 8 (a.hi &&& 0xFF).toNat

/-- Interpret a `GF2_136` struct as an element of Mathlib's quotient field
    `K_128s = AdjoinRoot PolaronFormal.Fields.polaron128s_poly`. -/
noncomputable def toField (a : GF2_136) : AdjoinRoot PolaronFormal.Fields.polaron128s_poly :=
  AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly (toPoly a)

end

/-! ## Section 3: Fundamental `polyOfBits` & Bitwise Algebra Lemmas -/

private theorem zmod2_two_eq_zero : (2 : Polynomial (ZMod 2)) = 0 := by
  have h : (2 : ZMod 2) = 0 := by decide
  rw [← map_ofNat C 2, h, map_zero]

private theorem poly_zmod2_sub_eq_add (p q : Polynomial (ZMod 2)) : p - q = p + q := by
  have h := zmod2_two_eq_zero
  linear_combination -q * h

private theorem poly_zmod2_add_sq (p q : Polynomial (ZMod 2)) :
    (p + q) ^ 2 = p ^ 2 + q ^ 2 := by
  have h := zmod2_two_eq_zero
  linear_combination p * q * h

private theorem poly_zmod2_sum_sq {ι : Type*} (s : Finset ι) (f : ι → Polynomial (ZMod 2)) :
    (∑ i ∈ s, f i) ^ 2 = ∑ i ∈ s, (f i) ^ 2 := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | insert a s ha ih =>
    rw [Finset.sum_insert ha, Finset.sum_insert ha, poly_zmod2_add_sq, ih]

private theorem finset_sum_coeff {ι : Type*} (s : Finset ι) (f : ι → Polynomial (ZMod 2)) (d : Nat) :
    (∑ i ∈ s, f i).coeff d = ∑ i ∈ s, (f i).coeff d := by
  simp

private theorem coeff_polyOfBits (n val d : Nat) :
    (polyOfBits n val).coeff d = if d < n ∧ val.testBit d = true then 1 else 0 := by
  unfold polyOfBits
  rw [finset_sum_coeff]
  by_cases hd : d < n
  · rw [Finset.sum_eq_single d]
    · by_cases hb : val.testBit d = true
      · simp [hd, hb, Polynomial.coeff_X_pow]
      · simp [hd, hb]
    · intro k _ hkd
      by_cases hb : val.testBit k = true
      · simp [hb, Polynomial.coeff_X_pow, Ne.symm hkd]
      · simp [hb]
    · intro hmem
      exact absurd (Finset.mem_range.mpr hd) hmem
  · simp only [hd, false_and, ↓reduceIte]
    apply Finset.sum_eq_zero
    intro k hk
    have hlt : k < n := Finset.mem_range.mp hk
    have hne : d ≠ k := by omega
    by_cases hb : val.testBit k = true
    · simp [hb, Polynomial.coeff_X_pow, hne]
    · simp [hb]

private theorem polyOfBits_eq_of_testBit_eq {n val₁ val₂ : Nat}
    (h : ∀ d < n, val₁.testBit d = val₂.testBit d) :
    polyOfBits n val₁ = polyOfBits n val₂ := by
  ext d
  simp only [coeff_polyOfBits]
  by_cases hd : d < n
  · simp [hd, h d hd]
  · simp [hd]

private theorem polyOfBits_zero (n : Nat) : polyOfBits n 0 = 0 := by
  ext d
  simp [coeff_polyOfBits]

private theorem polyOfBits_lt {n m val : Nat} (hnm : n ≤ m) (hval : val < 2 ^ n) :
    polyOfBits m val = polyOfBits n val := by
  ext d
  simp only [coeff_polyOfBits]
  by_cases hd : d < n
  · have hdm : d < m := by omega
    simp [hd, hdm]
  · have htb : val.testBit d = false := by
      apply Nat.testBit_lt_two_pow
      calc val < 2 ^ n := hval
        _ ≤ 2 ^ d := Nat.pow_le_pow_right (by omega) (by omega)
    simp [hd, htb]

private theorem zmod2_xor_ite (p q : Bool) :
    (if (p ^^ q) = true then (1 : ZMod 2) else 0) =
      (if p = true then 1 else 0) + (if q = true then 1 else 0) := by
  cases p <;> cases q <;> decide

private theorem polyOfBits_xor (n a b : Nat) :
    polyOfBits n (a ^^^ b) = polyOfBits n a + polyOfBits n b := by
  ext d
  rw [Polynomial.coeff_add, coeff_polyOfBits, coeff_polyOfBits, coeff_polyOfBits]
  by_cases hd : d < n
  · simp only [hd, true_and, Nat.testBit_xor]
    exact zmod2_xor_ite (a.testBit d) (b.testBit d)
  · simp [hd]

private theorem polyOfBits_or_of_disjoint (n a b : Nat)
    (hdisj : ∀ d < n, ¬(a.testBit d = true ∧ b.testBit d = true)) :
    polyOfBits n (a ||| b) = polyOfBits n a + polyOfBits n b := by
  ext d
  rw [Polynomial.coeff_add, coeff_polyOfBits, coeff_polyOfBits, coeff_polyOfBits]
  by_cases hd : d < n
  · simp only [hd, true_and, Nat.testBit_or]
    have hnb := hdisj d hd
    cases ha : a.testBit d <;> cases hb : b.testBit d <;> simp_all
  · simp [hd]

private theorem coeff_X_pow_mul_polyOfBits (s n val d : Nat) :
    (X ^ s * polyOfBits n val).coeff d =
      if s ≤ d ∧ d - s < n ∧ val.testBit (d - s) = true then 1 else 0 := by
  rw [Polynomial.coeff_X_pow_mul']
  by_cases hsd : s ≤ d
  · simp only [hsd, ↓reduceIte, true_and, coeff_polyOfBits]
  · simp only [hsd, ↓reduceIte, false_and]

private theorem polyOfBits_split (a b val : Nat) :
    polyOfBits (a + b) val = polyOfBits a val + X ^ a * polyOfBits b (val >>> a) := by
  ext d
  rw [Polynomial.coeff_add, coeff_polyOfBits, coeff_polyOfBits, coeff_X_pow_mul_polyOfBits]
  by_cases hda : d < a
  · have h1 : d < a + b := by omega
    have h2 : ¬(a ≤ d) := by omega
    simp [hda, h1, h2]
  · have ha : a ≤ d := by omega
    by_cases hdb : d < a + b
    · have hsub : d - a < b := by omega
      have htb : (val >>> a).testBit (d - a) = val.testBit d := by
        rw [Nat.testBit_shiftRight, show a + (d - a) = d by omega]
      simp [hda, ha, hdb, hsub, htb]
    · have hsub : ¬(d - a < b) := by omega
      simp [hda, ha, hdb, hsub]

private theorem uint64_testBit_shiftLeft (x s : UInt64) (hs : s.toNat < 64) (d : Nat) :
    (x <<< s).toNat.testBit d =
      (decide (d < 64) && decide (s.toNat ≤ d) && x.toNat.testBit (d - s.toNat)) := by
  have hmod : s.toNat % 64 = s.toNat := Nat.mod_eq_of_lt hs
  rw [UInt64.toNat_shiftLeft, hmod, Nat.testBit_mod_two_pow, Nat.testBit_shiftLeft]
  cases hd : decide (d < 64) <;> cases hsd : decide (s.toNat ≤ d) <;> simp

private theorem uint64_testBit_shiftRight (x s : UInt64) (hs : s.toNat < 64) (d : Nat) :
    (x >>> s).toNat.testBit d = x.toNat.testBit (s.toNat + d) := by
  have hmod : s.toNat % 64 = s.toNat := Nat.mod_eq_of_lt hs
  rw [UInt64.toNat_shiftRight, hmod, Nat.testBit_shiftRight]

private theorem uint32_testBit_shiftRight (x s : UInt32) (hs : s.toNat < 32) (d : Nat) :
    (x >>> s).toNat.testBit d = x.toNat.testBit (s.toNat + d) := by
  have hmod : s.toNat % 32 = s.toNat := Nat.mod_eq_of_lt hs
  rw [UInt32.toNat_shiftRight, hmod, Nat.testBit_shiftRight]

private theorem uint64_toNat_and_ff_lt (x : UInt64) : (x &&& 0xFF).toNat < 256 := by
  rw [UInt64.toNat_and]
  have hff : (0xFF : UInt64).toNat = 255 := rfl
  rw [hff]
  exact Nat.lt_of_le_of_lt Nat.and_le_right (by omega)

private theorem uint64_shiftRight_lt (x s : UInt64) (hs : s.toNat < 64) :
    (x >>> s).toNat < 2 ^ (64 - s.toNat) := by
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hmod : s.toNat % 64 = s.toNat := Nat.mod_eq_of_lt hs
  rw [UInt64.toNat_shiftRight, hmod, Nat.shiftRight_eq_div_pow]
  rw [Nat.div_lt_iff_lt_mul (Nat.two_pow_pos _), ← pow_add, Nat.sub_add_cancel (by omega)]
  exact hx

private theorem uint64_toNat_sub_64 (s : UInt64) (hs64 : s.toNat < 64) :
    (64 - s).toNat = 64 - s.toNat := by
  rw [UInt64.toNat_sub]
  have h64 : (64 : UInt64).toNat = 64 := rfl
  omega

private theorem polyOfBits_shiftLeft_add_shiftRight (x s : UInt64)
    (hs0 : 0 < s.toNat) (hs64 : s.toNat < 64) :
    polyOfBits 64 (x <<< s).toNat + X ^ 64 * polyOfBits 64 (x >>> (64 - s)).toNat =
      X ^ s.toNat * polyOfBits 64 x.toNat := by
  have hsub : (64 - s).toNat = 64 - s.toNat := uint64_toNat_sub_64 s hs64
  have hsub_lt : (64 - s).toNat < 64 := by omega
  ext d
  rw [Polynomial.coeff_add, coeff_polyOfBits, coeff_X_pow_mul_polyOfBits,
    coeff_X_pow_mul_polyOfBits]
  rw [uint64_testBit_shiftLeft x s hs64 d]
  by_cases hd64 : d < 64
  · have hnge : ¬(64 ≤ d) := by omega
    by_cases hsd : s.toNat ≤ d
    · have hlt64 : d - s.toNat < 64 := by omega
      simp [hd64, hnge, hsd, hlt64]
    · simp [hd64, hnge, hsd]
  · have hge : 64 ≤ d := by omega
    have hsd : s.toNat ≤ d := by omega
    rw [uint64_testBit_shiftRight x (64 - s) hsub_lt (d - 64)]
    have hidx : (64 - s).toNat + (d - 64) = d - s.toNat := by omega
    rw [hidx]
    by_cases hlt : d - s.toNat < 64
    · have hsub64 : d - 64 < 64 := by omega
      simp [hd64, hge, hsd, hlt, hsub64]
    · have htb : x.toNat.testBit (d - s.toNat) = false := by
        apply Nat.testBit_lt_two_pow
        calc x.toNat < 2 ^ 64 := x.toBitVec.isLt
          _ ≤ 2 ^ (d - s.toNat) := Nat.pow_le_pow_right (by omega) (by omega)
      simp [hd64, hge, hsd, hlt, htb]

private theorem polyOfBits_shiftLeft_of_lt (x s : UInt64)
    (hs64 : s.toNat < 64) (hlt : x.toNat < 2 ^ (64 - s.toNat)) :
    polyOfBits 64 (x <<< s).toNat = X ^ s.toNat * polyOfBits 64 x.toNat := by
  by_cases hs0 : s.toNat = 0
  · have hsh : (x <<< s).toNat = x.toNat := by
      rw [UInt64.toNat_shiftLeft, hs0]
      simp
    rw [hsh, hs0, pow_zero, one_mul]
  · have hpos : 0 < s.toNat := by omega
    have h := polyOfBits_shiftLeft_add_shiftRight x s hpos hs64
    have hsub : (64 - s).toNat = 64 - s.toNat := uint64_toNat_sub_64 s hs64
    have hzero : (x >>> (64 - s)).toNat = 0 := by
      rw [UInt64.toNat_shiftRight, Nat.mod_eq_of_lt (by omega), hsub, Nat.shiftRight_eq_div_pow]
      exact Nat.div_eq_of_lt hlt
    rw [hzero, polyOfBits_zero, mul_zero, add_zero] at h
    exact h

/-! ## Section 4: `bmul32` — 4-Bit-Spaced Carryless Multiplication (`c/src/gf2_136.c:13-33`) -/

private theorem mask32_testBit :
    ∀ d : Fin 32, (0x11111111 : UInt32).toNat.testBit d.val = (d.val % 4 == 0) := by
  decide

private theorem mask64_testBit :
    ∀ d : Fin 64, (0x1111111111111111 : UInt64).toNat.testBit d.val = (d.val % 4 == 0) := by
  decide

private theorem mask32_testBit_nat (d : Nat) :
    (0x11111111 : UInt32).toNat.testBit d = (decide (d < 32) && (d % 4 == 0)) := by
  by_cases hd : d < 32
  · simpa [hd] using mask32_testBit ⟨d, hd⟩
  · have hfalse : (0x11111111 : UInt32).toNat.testBit d = false := by
      apply Nat.testBit_lt_two_pow
      calc (0x11111111 : UInt32).toNat < 2 ^ 32 := by decide
        _ ≤ 2 ^ d := Nat.pow_le_pow_right (by omega) (by omega)
    rw [hfalse]
    simp [hd]

private theorem mask64_testBit_nat (d : Nat) :
    (0x1111111111111111 : UInt64).toNat.testBit d = (decide (d < 64) && (d % 4 == 0)) := by
  by_cases hd : d < 64
  · simpa [hd] using mask64_testBit ⟨d, hd⟩
  · have hfalse : (0x1111111111111111 : UInt64).toNat.testBit d = false := by
      apply Nat.testBit_lt_two_pow
      calc (0x1111111111111111 : UInt64).toNat < 2 ^ 64 := by decide
        _ ≤ 2 ^ d := Nat.pow_le_pow_right (by omega) (by omega)
    rw [hfalse]
    simp [hd]

private def bit4 (n i : Nat) : Nat :=
  if n.testBit (4 * i) then 1 else 0

private theorem bit4_le_one (n i : Nat) : bit4 n i ≤ 1 := by
  unfold bit4; split <;> omega

private theorem testBit_eq_zero_imp_zero {n : Nat} (h : ∀ k, n.testBit k = false) : n = 0 := by
  apply Nat.eq_of_testBit_eq
  intro k
  rw [h k, Nat.zero_testBit]

private theorem nat_testBit_eq_decide (n k : Nat) :
    n.testBit k = decide ((n / 2 ^ k) % 2 = 1) := by
  rw [Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.and_comm, Nat.and_one_is_mod]
  have h01 : (n / 2 ^ k) % 2 = 0 ∨ (n / 2 ^ k) % 2 = 1 := by omega
  rcases h01 with h0 | h1
  · simp [h0]
  · simp [h1]

private theorem spaced4_nat_eq_sum :
    ∀ (r n : Nat), (∀ k, n.testBit k = true → k < 4 * r ∧ k % 4 = 0) →
      n = ∑ i ∈ Finset.range r, bit4 n i * 16 ^ i
  | 0, n, hn => by
    simp only [Finset.range_zero, Finset.sum_empty]
    apply testBit_eq_zero_imp_zero
    intro k
    cases htb : n.testBit k with
    | false => rfl
    | true =>
      have := (hn k htb).1
      omega
  | r + 1, n, hn => by
    have hdiv_spaced : ∀ k, (n / 16).testBit k = true → k < 4 * r ∧ k % 4 = 0 := by
      intro k hk
      have hk' : n.testBit (4 + k) = true := by
        rw [show n / 16 = n >>> 4 by rw [Nat.shiftRight_eq_div_pow], Nat.testBit_shiftRight] at hk
        exact hk
      have := hn (4 + k) hk'
      omega
    have hih := spaced4_nat_eq_sum r (n / 16) hdiv_spaced
    have h1 : (n / 2) % 2 = 0 := by
      have htb : n.testBit 1 = false := by
        cases hb : n.testBit 1 with
        | false => rfl
        | true => have := (hn 1 hb).2; omega
      rw [nat_testBit_eq_decide] at htb
      have : (n / 2) % 2 ≠ 1 := by simpa using htb
      omega
    have h2 : (n / 4) % 2 = 0 := by
      have htb : n.testBit 2 = false := by
        cases hb : n.testBit 2 with
        | false => rfl
        | true => have := (hn 2 hb).2; omega
      rw [nat_testBit_eq_decide] at htb
      have : (n / 4) % 2 ≠ 1 := by simpa using htb
      omega
    have h3 : (n / 8) % 2 = 0 := by
      have htb : n.testBit 3 = false := by
        cases hb : n.testBit 3 with
        | false => rfl
        | true => have := (hn 3 hb).2; omega
      rw [nat_testBit_eq_decide] at htb
      have : (n / 8) % 2 ≠ 1 := by simpa using htb
      omega
    have hmod16 : n % 16 = bit4 n 0 := by
      unfold bit4
      rw [mul_zero, nat_testBit_eq_decide, pow_zero, Nat.div_one]
      have hbit : n % 16 = n % 2 + 2 * ((n / 2) % 2) + 4 * ((n / 4) % 2) + 8 * ((n / 8) % 2) := by
        omega
      by_cases h0 : n % 2 = 1
      · simp [h0]; omega
      · simp [h0]; omega
    have hsplit : n = n % 16 + 16 * (n / 16) := by omega
    have hshift : ∀ i ∈ Finset.range r,
        16 * (bit4 (n / 16) i * 16 ^ i) = bit4 n (i + 1) * 16 ^ (i + 1) := by
      intro i _
      have htb : (n / 16).testBit (4 * i) = n.testBit (4 * (i + 1)) := by
        rw [show n / 16 = n >>> 4 by rw [Nat.shiftRight_eq_div_pow], Nat.testBit_shiftRight]
        congr 1; omega
      simp only [bit4, htb, pow_succ]
      ring
    conv_lhs => rw [hsplit, hmod16, hih]
    rw [Finset.sum_range_succ', Finset.mul_sum, Finset.sum_congr rfl hshift]
    simp [add_comm]

private theorem base_sum_lt {B : Nat} (hB : 1 < B) :
    ∀ (m : Nat) (c : Nat → Nat), (∀ k < m, c k < B) →
      ∑ k ∈ Finset.range m, c k * B ^ k < B ^ m
  | 0, _, _ => by simp
  | m + 1, c, hc => by
    rw [Finset.sum_range_succ']
    have h0 : c 0 < B := hc 0 (by omega)
    have hih := base_sum_lt hB m (fun k => c (k + 1)) (fun k hk => hc (k + 1) (by omega))
    have hmul : ∑ k ∈ Finset.range m, c (k + 1) * B ^ (k + 1) =
        B * ∑ k ∈ Finset.range m, c (k + 1) * B ^ k := by
      rw [Finset.mul_sum]
      refine Finset.sum_congr rfl fun k _ => ?_
      rw [pow_succ]; ring
    rw [hmul, pow_zero, mul_one, pow_succ']
    have : B * (∑ k ∈ Finset.range m, c (k + 1) * B ^ k) + B ≤ B * B ^ m := by
      calc B * (∑ k ∈ Finset.range m, c (k + 1) * B ^ k) + B
          = B * ((∑ k ∈ Finset.range m, c (k + 1) * B ^ k) + 1) := by ring
        _ ≤ B * B ^ m := Nat.mul_le_mul_left B hih
    omega

private theorem base_sum_digit {B : Nat} (hB : 1 < B) :
    ∀ (m : Nat) (c : Nat → Nat), (∀ k < m, c k < B) →
      ∀ k < m, ((∑ j ∈ Finset.range m, c j * B ^ j) / B ^ k) % B = c k
  | 0, _, _, k, hk => by omega
  | m + 1, c, hc, k, hk => by
    rw [Finset.sum_range_succ', pow_zero, mul_one]
    have hmul : ∑ j ∈ Finset.range m, c (j + 1) * B ^ (j + 1) =
        B * ∑ j ∈ Finset.range m, c (j + 1) * B ^ j := by
      rw [Finset.mul_sum]
      refine Finset.sum_congr rfl fun j _ => ?_
      rw [pow_succ]; ring
    rw [hmul]
    have h0 : c 0 < B := hc 0 (by omega)
    cases k with
    | zero =>
      rw [pow_zero, Nat.div_one, add_comm, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt h0]
    | succ k' =>
      have hdiv : (B * (∑ j ∈ Finset.range m, c (j + 1) * B ^ j) + c 0) / B ^ (k' + 1) =
          (∑ j ∈ Finset.range m, c (j + 1) * B ^ j) / B ^ k' := by
        rw [pow_succ', ← Nat.div_div_eq_div_mul, add_comm,
          Nat.add_mul_div_left _ _ (by omega), Nat.div_eq_of_lt h0, zero_add]
      rw [hdiv]
      exact base_sum_digit hB m (fun j => c (j + 1)) (fun j hj => hc (j + 1) (by omega))
        k' (by omega)

private def conv4 (u v k : Nat) : Nat :=
  ∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
    if i + j = k then bit4 u i * bit4 v j else 0

private theorem conv4_le_8 (u v k : Nat) : conv4 u v k ≤ 8 := by
  unfold conv4
  calc ∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
        (if i + j = k then bit4 u i * bit4 v j else 0)
      ≤ ∑ _i ∈ Finset.range 8, 1 := by
        apply Finset.sum_le_sum
        intro i _
        by_cases hki : i ≤ k ∧ k - i < 8
        · rw [Finset.sum_eq_single (k - i)]
          · have h1 := bit4_le_one u i
            have h2 := bit4_le_one v (k - i)
            have hsum : i + (k - i) = k := by omega
            simp only [hsum, ↓reduceIte]
            exact Nat.mul_le_mul h1 h2
          · intro j _ hne
            have : i + j ≠ k := by omega
            simp [this]
          · intro hmem
            exact absurd (Finset.mem_range.mpr hki.2) hmem
        · rw [Finset.sum_eq_zero]
          · omega
          · intro j hj
            have hlt : j < 8 := Finset.mem_range.mp hj
            have : i + j ≠ k := by omega
            simp [this]
    _ = 8 := by simp

private theorem conv4_14_le_1 (u v : Nat) : conv4 u v 14 ≤ 1 := by
  unfold conv4
  rw [Finset.sum_eq_single 7]
  · rw [Finset.sum_eq_single 7]
    · simp only [↓reduceIte]
      exact Nat.mul_le_mul (bit4_le_one u 7) (bit4_le_one v 7)
    · intro j hj hne
      have : j < 8 := Finset.mem_range.mp hj
      have : 7 + j ≠ 14 := by omega
      simp [this]
    · intro hmem; exact absurd (by decide : 7 ∈ Finset.range 8) hmem
  · intro i hi hne
    apply Finset.sum_eq_zero
    intro j hj
    have hi' : i < 8 := Finset.mem_range.mp hi
    have hj' : j < 8 := Finset.mem_range.mp hj
    have : i + j ≠ 14 := by omega
    simp [this]
  · intro hmem; exact absurd (by decide : 7 ∈ Finset.range 8) hmem

private theorem spaced4_mul_eq_conv (u v : Nat)
    (hu : ∀ k, u.testBit k = true → k < 32 ∧ k % 4 = 0)
    (hv : ∀ k, v.testBit k = true → k < 32 ∧ k % 4 = 0) :
    u * v = ∑ k ∈ Finset.range 15, conv4 u v k * 16 ^ k := by
  have hu' := spaced4_nat_eq_sum 8 u hu
  have hv' := spaced4_nat_eq_sum 8 v hv
  conv_lhs => rw [hu', hv']
  rw [Finset.sum_mul]
  simp_rw [Finset.mul_sum]
  have hterm : ∀ i ∈ Finset.range 8, ∀ j ∈ Finset.range 8,
      bit4 u i * 16 ^ i * (bit4 v j * 16 ^ j) =
        ∑ k ∈ Finset.range 15, (if i + j = k then bit4 u i * bit4 v j else 0) * 16 ^ k := by
    intro i hi j hj
    have hi' : i < 8 := Finset.mem_range.mp hi
    have hj' : j < 8 := Finset.mem_range.mp hj
    rw [Finset.sum_eq_single (i + j)]
    · simp only [↓reduceIte, pow_add]; ring
    · intro k _ hne; simp [Ne.symm hne]
    · intro hmem; exact absurd (Finset.mem_range.mpr (by omega)) hmem
  calc ∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8, bit4 u i * 16 ^ i * (bit4 v j * 16 ^ j)
      = ∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
          ∑ k ∈ Finset.range 15, (if i + j = k then bit4 u i * bit4 v j else 0) * 16 ^ k := by
        refine Finset.sum_congr rfl fun i hi => Finset.sum_congr rfl fun j hj => hterm i hi j hj
    _ = ∑ i ∈ Finset.range 8, ∑ k ∈ Finset.range 15, ∑ j ∈ Finset.range 8,
          (if i + j = k then bit4 u i * bit4 v j else 0) * 16 ^ k := by
        refine Finset.sum_congr rfl fun i _ => Finset.sum_comm
    _ = ∑ k ∈ Finset.range 15, ∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
          (if i + j = k then bit4 u i * bit4 v j else 0) * 16 ^ k := Finset.sum_comm
    _ = ∑ k ∈ Finset.range 15, conv4 u v k * 16 ^ k := by
        refine Finset.sum_congr rfl fun k _ => ?_
        unfold conv4
        rw [Finset.sum_mul]
        refine Finset.sum_congr rfl fun i _ => ?_
        rw [Finset.sum_mul]

private theorem spaced4_mul_lt (u v : Nat)
    (hu : ∀ k, u.testBit k = true → k < 32 ∧ k % 4 = 0)
    (hv : ∀ k, v.testBit k = true → k < 32 ∧ k % 4 = 0) :
    u * v < 2 ^ 57 := by
  rw [spaced4_mul_eq_conv u v hu hv, Finset.sum_range_succ]
  have hlt14 : ∑ k ∈ Finset.range 14, conv4 u v k * 16 ^ k < 16 ^ 14 :=
    base_sum_lt (by omega) 14 (conv4 u v) (fun k _ => by have := conv4_le_8 u v k; omega)
  have h14 : conv4 u v 14 ≤ 1 := conv4_14_le_1 u v
  have hpow : 16 ^ 14 = 2 ^ 56 := by norm_num
  have hlast : conv4 u v 14 * 16 ^ 14 ≤ 2 ^ 56 := by
    calc conv4 u v 14 * 16 ^ 14 ≤ 1 * 16 ^ 14 := Nat.mul_le_mul_right _ h14
      _ = 2 ^ 56 := by omega
  omega

private theorem spaced4_poly_eq_sum (n : Nat)
    (hn : ∀ k, n.testBit k = true → k < 32 ∧ k % 4 = 0) :
    polyOfBits 32 n = ∑ i ∈ Finset.range 8, C ((bit4 n i : Nat) : ZMod 2) * X ^ (4 * i) := by
  ext d
  rw [coeff_polyOfBits, finset_sum_coeff]
  by_cases hd : d < 32 ∧ d % 4 = 0
  · have hq : d / 4 < 8 := by omega
    have h4q : 4 * (d / 4) = d := by omega
    rw [Finset.sum_eq_single (d / 4)]
    · rw [Polynomial.coeff_C_mul_X_pow, ite_eq_left_iff.mpr (fun h => absurd h4q.symm h)]
      unfold bit4
      rw [h4q]
      by_cases hb : n.testBit d = true <;> simp [hd.1, hb]
    · intro i _ hne
      rw [Polynomial.coeff_C_mul_X_pow, ite_eq_right_iff.mpr (fun h => by omega)]
    · intro hmem; exact absurd (Finset.mem_range.mpr hq) hmem
  · have hlhs : ¬(d < 32 ∧ n.testBit d = true) := by
      intro ⟨h1, h2⟩
      exact hd ⟨h1, (hn d h2).2⟩
    rw [ite_eq_right_iff.mpr (fun h => absurd h hlhs)]
    symm
    apply Finset.sum_eq_zero
    intro i hi
    have hi' : i < 8 := Finset.mem_range.mp hi
    rw [Polynomial.coeff_C_mul_X_pow, ite_eq_right_iff.mpr (fun h => by omega)]

private theorem zmod2_cast_mod (n : Nat) : ((n % 2 : Nat) : ZMod 2) = (n : ZMod 2) := by
  have h : n = 2 * (n / 2) + n % 2 := (Nat.div_add_mod n 2).symm
  conv_rhs => rw [h]
  push_cast
  have h2 : (2 : ZMod 2) = 0 := by decide
  rw [h2, zero_mul, zero_add]

private theorem spaced4_mul_poly (u v : UInt64)
    (hu : ∀ k, u.toNat.testBit k = true → k < 32 ∧ k % 4 = 0)
    (hv : ∀ k, v.toNat.testBit k = true → k < 32 ∧ k % 4 = 0) :
    polyOfBits 64 (((u * v) &&& 0x1111111111111111).toNat) =
      polyOfBits 32 u.toNat * polyOfBits 32 v.toNat := by
  have hmul_lt : u.toNat * v.toNat < 2 ^ 57 := spaced4_mul_lt u.toNat v.toNat hu hv
  have hmul_u64 : (u * v).toNat = u.toNat * v.toNat := by
    rw [UInt64.toNat_mul]
    exact Nat.mod_eq_of_lt (by omega)
  rw [spaced4_poly_eq_sum u.toNat hu, spaced4_poly_eq_sum v.toNat hv]
  rw [Finset.sum_mul]
  simp_rw [Finset.mul_sum]
  ext d
  rw [coeff_polyOfBits, UInt64.toNat_and, Nat.testBit_and, hmul_u64, mask64_testBit_nat]
  rw [finset_sum_coeff]
  simp_rw [finset_sum_coeff]
  have hcoeff_ij : ∀ i j : Nat,
      (C ((bit4 u.toNat i : Nat) : ZMod 2) * X ^ (4 * i) *
        (C ((bit4 v.toNat j : Nat) : ZMod 2) * X ^ (4 * j))).coeff d =
      if 4 * (i + j) = d then ((bit4 u.toNat i * bit4 v.toNat j : Nat) : ZMod 2) else 0 := by
    intro i j
    have heq : C ((bit4 u.toNat i : Nat) : ZMod 2) * X ^ (4 * i) *
        (C ((bit4 v.toNat j : Nat) : ZMod 2) * X ^ (4 * j)) =
        C ((bit4 u.toNat i * bit4 v.toNat j : Nat) : ZMod 2) * X ^ (4 * (i + j)) := by
      push_cast; rw [map_mul, mul_add, pow_add]; ring
    rw [heq, Polynomial.coeff_C_mul_X_pow]
    by_cases h : d = 4 * (i + j) <;> simp [h, eq_comm]
  simp_rw [hcoeff_ij]
  by_cases hd : d < 60 ∧ d % 4 = 0
  · set k := d / 4
    have hk15 : k < 15 := by omega
    have h4k : 4 * k = d := by omega
    have hd64 : d < 64 := by omega
    have hmod4 : (d % 4 == 0) = true := by simp [hd.2]
    have hdigit : ((u.toNat * v.toNat) / 16 ^ k) % 16 = conv4 u.toNat v.toNat k := by
      rw [spaced4_mul_eq_conv u.toNat v.toNat hu hv]
      exact base_sum_digit (by omega) 15 (conv4 u.toNat v.toNat)
        (fun j _ => by have := conv4_le_8 u.toNat v.toNat j; omega) k hk15
    have hbit : (u.toNat * v.toNat).testBit d = decide (conv4 u.toNat v.toNat k % 2 = 1) := by
      rw [← h4k, nat_testBit_eq_decide]
      have hpow : 2 ^ (4 * k) = 16 ^ k := by rw [pow_mul]; rfl
      rw [hpow]
      have hmod2 : ((u.toNat * v.toNat) / 16 ^ k) % 2 =
          (((u.toNat * v.toNat) / 16 ^ k) % 16) % 2 := by omega
      rw [hmod2, hdigit]
    have hrhs : (∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
        if 4 * (i + j) = d then ((bit4 u.toNat i * bit4 v.toNat j : Nat) : ZMod 2) else 0) =
        ((conv4 u.toNat v.toNat k : Nat) : ZMod 2) := by
      unfold conv4
      push_cast
      refine Finset.sum_congr rfl fun i _ => Finset.sum_congr rfl fun j _ => ?_
      by_cases hij : i + j = k
      · simp [hij, h4k]
      · have : 4 * (i + j) ≠ d := by omega
        simp [hij, this]
    rw [hrhs, ← zmod2_cast_mod, hbit]
    simp only [hd64, hmod4, decide_true, Bool.and_true, true_and]
    have h01 : conv4 u.toNat v.toNat k % 2 = 0 ∨ conv4 u.toNat v.toNat k % 2 = 1 := by omega
    rcases h01 with h0 | h1
    · simp [h0]
    · simp [h1]
  · have hrhs0 : (∑ i ∈ Finset.range 8, ∑ j ∈ Finset.range 8,
        if 4 * (i + j) = d then ((bit4 u.toNat i * bit4 v.toNat j : Nat) : ZMod 2) else 0) = 0 := by
      apply Finset.sum_eq_zero
      intro i hi
      apply Finset.sum_eq_zero
      intro j hj
      have hi' : i < 8 := Finset.mem_range.mp hi
      have hj' : j < 8 := Finset.mem_range.mp hj
      have hne : 4 * (i + j) ≠ d := by omega
      simp [hne]
    rw [hrhs0]
    by_cases hmod4 : d % 4 = 0
    · have hge60 : 60 ≤ d := by omega
      have htb : (u.toNat * v.toNat).testBit d = false := by
        apply Nat.testBit_lt_two_pow
        calc u.toNat * v.toNat < 2 ^ 57 := hmul_lt
          _ ≤ 2 ^ d := Nat.pow_le_pow_right (by omega) (by omega)
      simp [htb]
    · have hm : (d % 4 == 0) = false := by simp [hmod4]
      simp [hm]

private theorem spaced4_of_and_mask32 (x s : UInt32) :
    ∀ k, (((x >>> s) &&& 0x11111111).toUInt64).toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := by
  intro k hk
  rw [UInt32.toNat_toUInt64, UInt32.toNat_and, Nat.testBit_and, mask32_testBit_nat] at hk
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hk
  exact hk.2

private theorem polyOfBits_split4_term (x : UInt32) (r : UInt32) (hr : r.toNat < 4) (d : Nat) :
    (X ^ r.toNat * polyOfBits 32 (((x >>> r) &&& 0x11111111).toUInt64).toNat).coeff d =
      if d < 32 ∧ d % 4 = r.toNat ∧ x.toNat.testBit d = true then 1 else 0 := by
  rw [coeff_X_pow_mul_polyOfBits, UInt32.toNat_toUInt64, UInt32.toNat_and, Nat.testBit_and,
    mask32_testBit_nat, uint32_testBit_shiftRight x r (by omega)]
  by_cases hcond : d < 32 ∧ d % 4 = r.toNat
  · have hge : r.toNat ≤ d := by omega
    have hlt : d - r.toNat < 32 := by omega
    have hadd : r.toNat + (d - r.toNat) = d := by omega
    have hmod : ((d - r.toNat) % 4 == 0) = true := by simp; omega
    simp [hcond.1, hcond.2, hge, hlt, hadd, hmod]
  · have hlhs : ¬(r.toNat ≤ d ∧ d - r.toNat < 32 ∧
        (x.toNat.testBit (r.toNat + (d - r.toNat)) &&
          (decide (d - r.toNat < 32) && ((d - r.toNat) % 4 == 0))) = true) := by
      rintro ⟨hge, hlt, htb⟩
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at htb
      have : d < 32 ∧ d % 4 = r.toNat := by omega
      exact hcond this
    have hrhs : ¬(d < 32 ∧ d % 4 = r.toNat ∧ x.toNat.testBit d = true) :=
      fun ⟨h1, h2, _⟩ => hcond ⟨h1, h2⟩
    rw [ite_eq_right_iff.mpr (fun h => absurd h hlhs),
        ite_eq_right_iff.mpr (fun h => absurd h hrhs)]

private theorem polyOfBits_split4 (x : UInt32) :
    polyOfBits 32 x.toNat =
      polyOfBits 32 ((x &&& 0x11111111).toUInt64).toNat +
      X * polyOfBits 32 (((x >>> 1) &&& 0x11111111).toUInt64).toNat +
      X ^ 2 * polyOfBits 32 (((x >>> 2) &&& 0x11111111).toUInt64).toNat +
      X ^ 3 * polyOfBits 32 (((x >>> 3) &&& 0x11111111).toUInt64).toNat := by
  ext d
  simp only [Polynomial.coeff_add]
  have h0 : polyOfBits 32 ((x &&& 0x11111111).toUInt64).toNat =
      X ^ (0 : UInt32).toNat * polyOfBits 32 (((x >>> 0) &&& 0x11111111).toUInt64).toNat := by
    have : (0 : UInt32).toNat = 0 := rfl
    simp [this]
  have h1 : X * polyOfBits 32 (((x >>> 1) &&& 0x11111111).toUInt64).toNat =
      X ^ (1 : UInt32).toNat * polyOfBits 32 (((x >>> 1) &&& 0x11111111).toUInt64).toNat := by
    have : (1 : UInt32).toNat = 1 := rfl
    rw [this, pow_one]
  have h2 : X ^ 2 * polyOfBits 32 (((x >>> 2) &&& 0x11111111).toUInt64).toNat =
      X ^ (2 : UInt32).toNat * polyOfBits 32 (((x >>> 2) &&& 0x11111111).toUInt64).toNat := rfl
  have h3 : X ^ 3 * polyOfBits 32 (((x >>> 3) &&& 0x11111111).toUInt64).toNat =
      X ^ (3 : UInt32).toNat * polyOfBits 32 (((x >>> 3) &&& 0x11111111).toUInt64).toNat := rfl
  rw [h0, h1, h2, h3,
    polyOfBits_split4_term x 0 (by decide) d,
    polyOfBits_split4_term x 1 (by decide) d,
    polyOfBits_split4_term x 2 (by decide) d,
    polyOfBits_split4_term x 3 (by decide) d,
    coeff_polyOfBits]
  have r0 : (0 : UInt32).toNat = 0 := rfl
  have r1 : (1 : UInt32).toNat = 1 := rfl
  have r2 : (2 : UInt32).toNat = 2 := rfl
  have r3 : (3 : UInt32).toNat = 3 := rfl
  rw [r0, r1, r2, r3]
  have hmod := Nat.mod_lt d (show 0 < 4 by omega)
  interval_cases d % 4 <;> simp

private theorem xor_lt_two_pow {a b k : Nat} (ha : a < 2 ^ k) (hb : b < 2 ^ k) :
    a ^^^ b < 2 ^ k :=
  Nat.xor_lt_two_pow ha hb

private theorem and_lt_two_pow_left {a b k : Nat} (ha : a < 2 ^ k) :
    a &&& b < 2 ^ k :=
  Nat.lt_of_le_of_lt Nat.and_le_left ha

private theorem uint64_xor_and_dist (a b m : UInt64) :
    (a ^^^ b) &&& m = (a &&& m) ^^^ (b &&& m) := by
  apply UInt64.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change ((a ^^^ b) &&& m).toNat = ((a &&& m) ^^^ (b &&& m)).toNat
  apply Nat.eq_of_testBit_eq
  intro k
  simp only [UInt64.toNat_and, UInt64.toNat_xor, Nat.testBit_and, Nat.testBit_xor]
  cases a.toNat.testBit k <;> cases b.toNat.testBit k <;> cases m.toNat.testBit k <;> rfl

@[expose] public section

/--
**Theorem 1 (`bmul32` Exactness, `c/src/gf2_136.c:13-33`):**
For all `x y : UInt32`, the constant-time 4-bit-spaced integer-multiply routine `bmul32 x y`
computes the exact carryless polynomial product `polyOfBits 32 x * polyOfBits 32 y` in `F_2[X]`.
-/
theorem bmul32_correct (x y : UInt32) :
    polyOfBits 64 (bmul32 x y).toNat = polyOfBits 32 x.toNat * polyOfBits 32 y.toNat := by
  unfold bmul32
  dsimp only
  set M : UInt64 := 0x1111111111111111
  set a0 : UInt64 := (x &&& 0x11111111).toUInt64
  set a1 : UInt64 := ((x >>> 1) &&& 0x11111111).toUInt64
  set a2 : UInt64 := ((x >>> 2) &&& 0x11111111).toUInt64
  set a3 : UInt64 := ((x >>> 3) &&& 0x11111111).toUInt64
  set b0 : UInt64 := (y &&& 0x11111111).toUInt64
  set b1 : UInt64 := ((y >>> 1) &&& 0x11111111).toUInt64
  set b2 : UInt64 := ((y >>> 2) &&& 0x11111111).toUInt64
  set b3 : UInt64 := ((y >>> 3) &&& 0x11111111).toUInt64
  have ha0 : ∀ k, a0.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := by
    have h0 : x = x >>> 0 := by simp
    simpa [a0, ← h0] using spaced4_of_and_mask32 x 0
  have ha1 : ∀ k, a1.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 x 1
  have ha2 : ∀ k, a2.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 x 2
  have ha3 : ∀ k, a3.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 x 3
  have hb0 : ∀ k, b0.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := by
    have h0 : y = y >>> 0 := by simp
    simpa [b0, ← h0] using spaced4_of_and_mask32 y 0
  have hb1 : ∀ k, b1.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 y 1
  have hb2 : ∀ k, b2.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 y 2
  have hb3 : ∀ k, b3.toNat.testBit k = true → k < 32 ∧ k % 4 = 0 := spaced4_of_and_mask32 y 3
  have mul_lt : ∀ (u v : UInt64),
      (∀ k, u.toNat.testBit k = true → k < 32 ∧ k % 4 = 0) →
      (∀ k, v.toNat.testBit k = true → k < 32 ∧ k % 4 = 0) →
      (u * v).toNat < 2 ^ 57 := by
    intro u v hu hv
    have hlt := spaced4_mul_lt u.toNat v.toNat hu hv
    rw [UInt64.toNat_mul, Nat.mod_eq_of_lt (by omega)]
    exact hlt
  set z0 : UInt64 := (a0 * b0) &&& M
  set z1 : UInt64 := ((a0 * b1) ^^^ (a1 * b0)) &&& M
  set z2 : UInt64 := ((a0 * b2) ^^^ (a1 * b1) ^^^ (a2 * b0)) &&& M
  set z3 : UInt64 := ((a0 * b3) ^^^ (a1 * b2) ^^^ (a2 * b1) ^^^ (a3 * b0)) &&& M
  set z4 : UInt64 := ((a1 * b3) ^^^ (a2 * b2) ^^^ (a3 * b1)) &&& M
  set z5 : UInt64 := ((a2 * b3) ^^^ (a3 * b2)) &&& M
  set z6 : UInt64 := (a3 * b3) &&& M
  have hz1_lt : z1.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (by rw [UInt64.toNat_xor]; exact xor_lt_two_pow (mul_lt _ _ ha0 hb1) (mul_lt _ _ ha1 hb0))
  have hz2_lt : z2.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (by
      rw [UInt64.toNat_xor, UInt64.toNat_xor]
      exact xor_lt_two_pow (xor_lt_two_pow (mul_lt _ _ ha0 hb2) (mul_lt _ _ ha1 hb1)) (mul_lt _ _ ha2 hb0))
  have hz3_lt : z3.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (by
      rw [UInt64.toNat_xor, UInt64.toNat_xor, UInt64.toNat_xor]
      exact xor_lt_two_pow (xor_lt_two_pow (xor_lt_two_pow (mul_lt _ _ ha0 hb3) (mul_lt _ _ ha1 hb2)) (mul_lt _ _ ha2 hb1)) (mul_lt _ _ ha3 hb0))
  have hz4_lt : z4.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (by
      rw [UInt64.toNat_xor, UInt64.toNat_xor]
      exact xor_lt_two_pow (xor_lt_two_pow (mul_lt _ _ ha1 hb3) (mul_lt _ _ ha2 hb2)) (mul_lt _ _ ha3 hb1))
  have hz5_lt : z5.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (by rw [UInt64.toNat_xor]; exact xor_lt_two_pow (mul_lt _ _ ha2 hb3) (mul_lt _ _ ha3 hb2))
  have hz6_lt : z6.toNat < 2 ^ 57 := by
    rw [UInt64.toNat_and]
    exact and_lt_two_pow_left (mul_lt _ _ ha3 hb3)
  simp only [UInt64.toNat_xor, polyOfBits_xor]
  rw [polyOfBits_shiftLeft_of_lt z1 1 (by decide) (lt_of_lt_of_le hz1_lt (by norm_num))]
  rw [polyOfBits_shiftLeft_of_lt z2 2 (by decide) (lt_of_lt_of_le hz2_lt (by norm_num))]
  rw [polyOfBits_shiftLeft_of_lt z3 3 (by decide) (lt_of_lt_of_le hz3_lt (by norm_num))]
  rw [polyOfBits_shiftLeft_of_lt z4 4 (by decide) (lt_of_lt_of_le hz4_lt (by norm_num))]
  rw [polyOfBits_shiftLeft_of_lt z5 5 (by decide) (lt_of_lt_of_le hz5_lt (by norm_num))]
  rw [polyOfBits_shiftLeft_of_lt z6 6 (by decide) (lt_of_lt_of_le hz6_lt (by norm_num))]
  have hp0 : polyOfBits 64 z0.toNat = polyOfBits 32 a0.toNat * polyOfBits 32 b0.toNat :=
    spaced4_mul_poly a0 b0 ha0 hb0
  have hp1 : polyOfBits 64 z1.toNat =
      polyOfBits 32 a0.toNat * polyOfBits 32 b1.toNat +
      polyOfBits 32 a1.toNat * polyOfBits 32 b0.toNat := by
    simp only [z1, uint64_xor_and_dist, UInt64.toNat_xor, polyOfBits_xor]
    rw [spaced4_mul_poly a0 b1 ha0 hb1, spaced4_mul_poly a1 b0 ha1 hb0]
  have hp2 : polyOfBits 64 z2.toNat =
      polyOfBits 32 a0.toNat * polyOfBits 32 b2.toNat +
      polyOfBits 32 a1.toNat * polyOfBits 32 b1.toNat +
      polyOfBits 32 a2.toNat * polyOfBits 32 b0.toNat := by
    simp only [z2, uint64_xor_and_dist, UInt64.toNat_xor, polyOfBits_xor]
    rw [spaced4_mul_poly a0 b2 ha0 hb2, spaced4_mul_poly a1 b1 ha1 hb1, spaced4_mul_poly a2 b0 ha2 hb0]
  have hp3 : polyOfBits 64 z3.toNat =
      polyOfBits 32 a0.toNat * polyOfBits 32 b3.toNat +
      polyOfBits 32 a1.toNat * polyOfBits 32 b2.toNat +
      polyOfBits 32 a2.toNat * polyOfBits 32 b1.toNat +
      polyOfBits 32 a3.toNat * polyOfBits 32 b0.toNat := by
    simp only [z3, uint64_xor_and_dist, UInt64.toNat_xor, polyOfBits_xor]
    rw [spaced4_mul_poly a0 b3 ha0 hb3, spaced4_mul_poly a1 b2 ha1 hb2,
      spaced4_mul_poly a2 b1 ha2 hb1, spaced4_mul_poly a3 b0 ha3 hb0]
  have hp4 : polyOfBits 64 z4.toNat =
      polyOfBits 32 a1.toNat * polyOfBits 32 b3.toNat +
      polyOfBits 32 a2.toNat * polyOfBits 32 b2.toNat +
      polyOfBits 32 a3.toNat * polyOfBits 32 b1.toNat := by
    simp only [z4, uint64_xor_and_dist, UInt64.toNat_xor, polyOfBits_xor]
    rw [spaced4_mul_poly a1 b3 ha1 hb3, spaced4_mul_poly a2 b2 ha2 hb2, spaced4_mul_poly a3 b1 ha3 hb1]
  have hp5 : polyOfBits 64 z5.toNat =
      polyOfBits 32 a2.toNat * polyOfBits 32 b3.toNat +
      polyOfBits 32 a3.toNat * polyOfBits 32 b2.toNat := by
    simp only [z5, uint64_xor_and_dist, UInt64.toNat_xor, polyOfBits_xor]
    rw [spaced4_mul_poly a2 b3 ha2 hb3, spaced4_mul_poly a3 b2 ha3 hb2]
  have hp6 : polyOfBits 64 z6.toNat = polyOfBits 32 a3.toNat * polyOfBits 32 b3.toNat :=
    spaced4_mul_poly a3 b3 ha3 hb3
  rw [hp0, hp1, hp2, hp3, hp4, hp5, hp6]
  rw [polyOfBits_split4 x, polyOfBits_split4 y]
  change _ = (polyOfBits 32 a0.toNat + X * polyOfBits 32 a1.toNat +
      X ^ 2 * polyOfBits 32 a2.toNat + X ^ 3 * polyOfBits 32 a3.toNat) *
    (polyOfBits 32 b0.toNat + X * polyOfBits 32 b1.toNat +
      X ^ 2 * polyOfBits 32 b2.toNat + X ^ 3 * polyOfBits 32 b3.toNat)
  have h1 : (1 : UInt64).toNat = 1 := rfl
  have h2 : (2 : UInt64).toNat = 2 := rfl
  have h3 : (3 : UInt64).toNat = 3 := rfl
  have h4 : (4 : UInt64).toNat = 4 := rfl
  have h5 : (5 : UInt64).toNat = 5 := rfl
  have h6 : (6 : UInt64).toNat = 6 := rfl
  rw [h1, h2, h3, h4, h5, h6]
  ring

end

/-! ## Section 5: `clmul64_ct` — 64×64 → 128 Karatsuba Carryless Multiply (`c/src/gf2_136.c:36-44`) -/

private theorem polyOfBits64_split32 (x : UInt64) :
    polyOfBits 64 x.toNat =
      polyOfBits 32 x.toUInt32.toNat + X ^ 32 * polyOfBits 32 (x >>> 32).toUInt32.toNat := by
  have h := polyOfBits_split 32 32 x.toNat
  have hlo : polyOfBits 32 x.toUInt32.toNat = polyOfBits 32 x.toNat := by
    apply polyOfBits_eq_of_testBit_eq
    intro d hd
    rw [UInt64.toNat_toUInt32, Nat.testBit_mod_two_pow]
    simp [hd]
  have hhi : polyOfBits 32 (x >>> 32).toUInt32.toNat = polyOfBits 32 (x.toNat >>> 32) := by
    apply polyOfBits_eq_of_testBit_eq
    intro d hd
    rw [UInt64.toNat_toUInt32, Nat.testBit_mod_two_pow, UInt64.toNat_shiftRight]
    have h32 : (32 : UInt64).toNat % 64 = 32 := rfl
    rw [h32]
    simp [hd]
  rw [hlo, hhi]
  exact h

@[expose] public section

/--
**Theorem 2 (`clmul64_ct` Exactness, `c/src/gf2_136.c:36-44`):**
For all `x y : UInt64`, the 3-way Karatsuba routine `clmul64_ct x y` computes the exact
128-bit carryless polynomial product `polyOfBits 64 x * polyOfBits 64 y` in `F_2[X]`.
-/
theorem clmul64_ct_correct (x y : UInt64) :
    let (lo, hi) := clmul64_ct x y
    polyOfBits 64 lo.toNat + X ^ 64 * polyOfBits 64 hi.toNat =
      polyOfBits 64 x.toNat * polyOfBits 64 y.toNat := by
  unfold clmul64_ct
  dsimp only
  set x0 : UInt32 := x.toUInt32
  set x1 : UInt32 := (x >>> 32).toUInt32
  set y0 : UInt32 := y.toUInt32
  set y1 : UInt32 := (y >>> 32).toUInt32
  set m0 : UInt64 := bmul32 x0 y0
  set m2 : UInt64 := bmul32 x1 y1
  set m1 : UInt64 := bmul32 (x0 ^^^ x1) (y0 ^^^ y1) ^^^ m0 ^^^ m2
  simp only [UInt64.toNat_xor, polyOfBits_xor]
  have hshift := polyOfBits_shiftLeft_add_shiftRight m1 32 (by decide) (by decide)
  have h32 : (64 - (32 : UInt64)) = 32 := rfl
  have h32n : (32 : UInt64).toNat = 32 := rfl
  rw [h32, h32n] at hshift
  have hm0 : polyOfBits 64 m0.toNat = polyOfBits 32 x0.toNat * polyOfBits 32 y0.toNat :=
    bmul32_correct x0 y0
  have hm2 : polyOfBits 64 m2.toNat = polyOfBits 32 x1.toNat * polyOfBits 32 y1.toNat :=
    bmul32_correct x1 y1
  have hm1 : polyOfBits 64 m1.toNat =
      (polyOfBits 32 x0.toNat + polyOfBits 32 x1.toNat) *
        (polyOfBits 32 y0.toNat + polyOfBits 32 y1.toNat) +
      polyOfBits 32 x0.toNat * polyOfBits 32 y0.toNat +
      polyOfBits 32 x1.toNat * polyOfBits 32 y1.toNat := by
    simp only [m1, UInt64.toNat_xor, polyOfBits_xor, bmul32_correct, UInt32.toNat_xor, hm0, hm2]
  rw [polyOfBits64_split32 x, polyOfBits64_split32 y]
  change polyOfBits 64 m0.toNat + polyOfBits 64 (m1 <<< 32).toNat +
      X ^ 64 * (polyOfBits 64 m2.toNat + polyOfBits 64 (m1 >>> 32).toNat) =
    (polyOfBits 32 x0.toNat + X ^ 32 * polyOfBits 32 x1.toNat) *
      (polyOfBits 32 y0.toNat + X ^ 32 * polyOfBits 32 y1.toNat)
  have h2 := zmod2_two_eq_zero
  linear_combination hshift + hm0 + X ^ 64 * hm2 + X ^ 32 * hm1 +
    X ^ 32 * (polyOfBits 32 x0.toNat * polyOfBits 32 y0.toNat +
              polyOfBits 32 x1.toNat * polyOfBits 32 y1.toNat) * h2

end

/-! ## Section 6: `spread32` — 5-Step Bit-Spreading Squarer (`c/src/gf2_136.c:47-55`) -/

private theorem smask16_testBit :
    ∀ d : Fin 64, (0x0000FFFF0000FFFF : UInt64).toNat.testBit d.val = ((d.val / 16) % 2 == 0) := by
  decide

private theorem smask8_testBit :
    ∀ d : Fin 64, (0x00FF00FF00FF00FF : UInt64).toNat.testBit d.val = ((d.val / 8) % 2 == 0) := by
  decide

private theorem smask4_testBit :
    ∀ d : Fin 64, (0x0F0F0F0F0F0F0F0F : UInt64).toNat.testBit d.val = ((d.val / 4) % 2 == 0) := by
  decide

private theorem smask2_testBit :
    ∀ d : Fin 64, (0x3333333333333333 : UInt64).toNat.testBit d.val = ((d.val / 2) % 2 == 0) := by
  decide

private theorem smask1_testBit :
    ∀ d : Fin 64, (0x5555555555555555 : UInt64).toNat.testBit d.val = ((d.val / 1) % 2 == 0) := by
  decide

private theorem spread_step (v : UInt32) (x mask : UInt64) (k : UInt64)
    (hk0 : 0 < k.toNat) (hk64 : k.toNat < 64)
    (hmask : ∀ d : Fin 64, mask.toNat.testBit d.val = ((d.val / k.toNat) % 2 == 0))
    (hx : ∀ d < 64, x.toNat.testBit d =
      (((d / (2 * k.toNat)) % 2 == 0) &&
        v.toNat.testBit (2 * k.toNat * (d / (4 * k.toNat)) + d % (2 * k.toNat)))) :
    ∀ d < 64, (((x ||| (x <<< k)) &&& mask).toNat).testBit d =
      (((d / k.toNat) % 2 == 0) &&
        v.toNat.testBit (k.toNat * (d / (2 * k.toNat)) + d % k.toNat)) := by
  intro d hd
  rw [UInt64.toNat_and, UInt64.toNat_or, Nat.testBit_and, Nat.testBit_or,
    uint64_testBit_shiftLeft x k hk64 d, hmask ⟨d, hd⟩]
  simp only [hd, decide_true, Bool.true_and]
  set K := k.toNat
  have hK : 0 < K := hk0
  have h2K : 0 < 2 * K := by omega
  have h4K : 0 < 4 * K := by omega
  by_cases hmod : (d / K) % 2 = 0
  · have hm_true : ((d / K) % 2 == 0) = true := by simp [hmod]
    rw [hm_true, Bool.and_true, Bool.true_and]
    -- Write `d = 2*K * (d / (2*K)) + r` where `r = d % K < K` (since `(d / K) % 2 = 0`).
    have hdiv2 : d / (2 * K) = (d / K) / 2 := by
      rw [show 2 * K = K * 2 by omega, ← Nat.div_div_eq_div_mul]
    have hdiv4 : d / (4 * K) = (d / (2 * K)) / 2 := by
      rw [show 4 * K = (2 * K) * 2 by omega, ← Nat.div_div_eq_div_mul]
    set q := d / (4 * K)
    set r := d % K
    have hr : r < K := Nat.mod_lt d hK
    have hd_half : d = 2 * K * (d / (2 * K)) + r := by
      have h1 : d = K * (d / K) + r := (Nat.div_add_mod d K).symm
      have h2 : d / K = 2 * (d / (2 * K)) := by omega
      calc d = K * (d / K) + r := h1
        _ = K * (2 * (d / (2 * K))) + r := by rw [h2]
        _ = 2 * K * (d / (2 * K)) + r := by ring
    by_cases hmod2 : (d / (2 * K)) % 2 = 0
    · have h2t : ((d / (2 * K)) % 2 == 0) = true := by simp [hmod2]
      have hd_eq : d = 4 * K * q + r := by
        have h3 : d / (2 * K) = 2 * q := by omega
        calc d = 2 * K * (d / (2 * K)) + r := hd_half
          _ = 2 * K * (2 * q) + r := by rw [h3]
          _ = 4 * K * q + r := by ring
      have hd_mod2K : d % (2 * K) = r := by
        rw [hd_eq, show 4 * K * q = (2 * K) * (2 * q) by ring, add_comm,
          Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
      have hidx : 2 * K * q + d % (2 * K) = K * (d / (2 * K)) + r := by
        have h3 : d / (2 * K) = 2 * q := by omega
        rw [hd_mod2K, h3]; ring
      have hsh_false : (decide (K ≤ d) && x.toNat.testBit (d - K)) = false := by
        by_cases hkd : K ≤ d
        · have hq_pos : 1 ≤ q := by
            by_contra hq0
            have hq_zero : q = 0 := Nat.lt_one_iff.mp (Nat.lt_of_not_ge hq0)
            have hd_r : d = r := by simpa [hq_zero] using hd_eq
            omega
          have hdsub : d - K = (2 * K) * (2 * q - 1) + (K + r) := by
            have h4 : 4 * K * q = (2 * K) * (2 * q - 1) + 2 * K := by
              have h2q : 2 * q = 2 * q - 1 + 1 := by omega
              calc 4 * K * q = (2 * K) * (2 * q) := by ring
                _ = (2 * K) * (2 * q - 1 + 1) := congrArg (2 * K * ·) h2q
                _ = (2 * K) * (2 * q - 1) + 2 * K := by ring
            omega
          have hsub_div : (d - K) / (2 * K) = 2 * q - 1 := by
            rw [hdsub, add_comm, Nat.add_mul_div_left _ _ h2K,
              Nat.div_eq_of_lt (by omega), zero_add]
          have hodd : ((d - K) / (2 * K)) % 2 = 1 := by rw [hsub_div]; omega
          rw [hx (d - K) (by omega)]
          simp [hkd, hodd]
        · simp [hkd]
      rw [hsh_false, Bool.or_false, hx d hd, h2t, Bool.true_and, hidx]
    · have h2f : ((d / (2 * K)) % 2 == 0) = false := by simp [hmod2]
      have h3 : d / (2 * K) = 2 * q + 1 := by omega
      have hd_eq : d = 4 * K * q + 2 * K + r := by rw [hd_half, h3]; ring
      have hkd : K ≤ d := by omega
      have hdsub : d - K = 4 * K * q + (K + r) := by omega
      have hsub_div2 : (d - K) / (2 * K) = 2 * q := by
        rw [hdsub, show 4 * K * q = (2 * K) * (2 * q) by ring, add_comm,
          Nat.add_mul_div_left _ _ h2K, Nat.div_eq_of_lt (by omega), zero_add]
      have hsub_div4 : (d - K) / (4 * K) = q := by
        rw [hdsub, add_comm, Nat.add_mul_div_left _ _ h4K,
          Nat.div_eq_of_lt (by omega), zero_add]
      have hsub_mod2 : (d - K) % (2 * K) = K + r := by
        rw [hdsub, show 4 * K * q = (2 * K) * (2 * q) by ring, add_comm,
          Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
      have hsub_even : ((d - K) / (2 * K)) % 2 = 0 := by rw [hsub_div2]; omega
      have hidx : 2 * K * ((d - K) / (4 * K)) + (d - K) % (2 * K) = K * (d / (2 * K)) + r := by
        rw [hsub_div4, hsub_mod2, h3]; ring
      rw [hx d hd, h2f, Bool.false_and, Bool.false_or, decide_eq_true hkd, Bool.true_and,
        hx (d - K) (by omega)]
      simp [hsub_even, hidx]
  · have hm_false : ((d / K) % 2 == 0) = false := by simp [hmod]
    rw [hm_false, Bool.and_false, Bool.false_and]

private theorem spread32_testBit (v : UInt32) (d : Nat) (hd : d < 64) :
    (spread32 v).toNat.testBit d = ((d % 2 == 0) && v.toNat.testBit (d / 2)) := by
  unfold spread32
  dsimp only
  have h0 : ∀ j < 64, v.toUInt64.toNat.testBit j =
      (((j / (2 * (16 : UInt64).toNat)) % 2 == 0) &&
        v.toNat.testBit (2 * (16 : UInt64).toNat * (j / (4 * (16 : UInt64).toNat)) +
          j % (2 * (16 : UInt64).toNat))) := by
    intro j hj
    rw [UInt32.toNat_toUInt64]
    have h16 : (16 : UInt64).toNat = 16 := rfl
    rw [h16]
    by_cases hj32 : j < 32
    · have h1 : (j / 32) % 2 = 0 := by omega
      have h2 : 32 * (j / 64) + j % 32 = j := by omega
      simp [h1, h2]
    · have h1 : (j / 32) % 2 = 1 := by omega
      have htb : v.toNat.testBit j = false := by
        apply Nat.testBit_lt_two_pow
        calc v.toNat < 2 ^ 32 := v.toBitVec.isLt
          _ ≤ 2 ^ j := Nat.pow_le_pow_right (by omega) (by omega)
      simp [h1, htb]
  have h1 := spread_step v v.toUInt64 0x0000FFFF0000FFFF 16 (by decide) (by decide) smask16_testBit h0
  have h2 := spread_step v _ 0x00FF00FF00FF00FF 8 (by decide) (by decide) smask8_testBit h1
  have h3 := spread_step v _ 0x0F0F0F0F0F0F0F0F 4 (by decide) (by decide) smask4_testBit h2
  have h4 := spread_step v _ 0x3333333333333333 2 (by decide) (by decide) smask2_testBit h3
  have h5 := spread_step v _ 0x5555555555555555 1 (by decide) (by decide) smask1_testBit h4 d hd
  have h1n : (1 : UInt64).toNat = 1 := rfl
  rw [h1n, Nat.div_one, Nat.one_mul, Nat.mod_one, add_zero, show 2 * 1 = 2 by rfl] at h5
  exact h5

@[expose] public section

/--
**Theorem 3 (`spread32` Exactness, `c/src/gf2_136.c:47-55`):**
For every `v : UInt32`, the 5-step bit-spreader `spread32 v` computes the exact Frobenius
polynomial square `(polyOfBits 32 v) ^ 2` in `F_2[X]`.
-/
theorem spread32_correct (v : UInt32) :
    polyOfBits 64 (spread32 v).toNat = (polyOfBits 32 v.toNat) ^ 2 := by
  unfold polyOfBits
  rw [poly_zmod2_sum_sq]
  ext d
  rw [finset_sum_coeff, finset_sum_coeff]
  have hsq : ∀ k : Nat,
      (if v.toNat.testBit k = true then (X : Polynomial (ZMod 2)) ^ k else 0) ^ 2 =
        if v.toNat.testBit k = true then X ^ (2 * k) else 0 := by
    intro k
    by_cases hb : v.toNat.testBit k = true
    · simp [hb, ← pow_mul, mul_comm]
    · simp [hb]
  simp_rw [hsq]
  have hlhs : (∑ k ∈ Finset.range 64,
      (if (spread32 v).toNat.testBit k = true then (X : Polynomial (ZMod 2)) ^ k else 0).coeff d) =
      if d < 64 ∧ (spread32 v).toNat.testBit d = true then 1 else 0 := by
    simpa [polyOfBits, finset_sum_coeff] using coeff_polyOfBits 64 (spread32 v).toNat d
  rw [hlhs]
  by_cases hd : d < 64 ∧ d % 2 = 0
  · have hhalf : d / 2 < 32 := by omega
    have h2h : 2 * (d / 2) = d := by omega
    rw [spread32_testBit v d hd.1]
    rw [Finset.sum_eq_single (d / 2)]
    · by_cases hb : v.toNat.testBit (d / 2) = true
      · simp [hd.1, hd.2, hb, h2h, Polynomial.coeff_X_pow]
      · simp [hd.1, hd.2, hb]
    · intro k _ hne
      by_cases hb : v.toNat.testBit k = true
      · simp [hb, Polynomial.coeff_X_pow, show d ≠ 2 * k by omega]
      · simp [hb]
    · intro hmem; exact absurd (Finset.mem_range.mpr hhalf) hmem
  · have hrhs : (∑ k ∈ Finset.range 32,
        (if v.toNat.testBit k = true then (X : Polynomial (ZMod 2)) ^ (2 * k) else 0).coeff d) = 0 := by
      apply Finset.sum_eq_zero
      intro k hk
      have hk' : k < 32 := Finset.mem_range.mp hk
      have hne : d ≠ 2 * k := by omega
      by_cases hb : v.toNat.testBit k = true
      · simp [hb, Polynomial.coeff_X_pow, hne]
      · simp [hb]
    rw [hrhs]
    by_cases hd64 : d < 64
    · rw [spread32_testBit v d hd64]
      have hodd : (d % 2 == 0) = false := by simp; omega
      simp [hd64, hodd]
    · simp [hd64]

end

/-! ## Section 7: `reduce_271_portable` — Unconditional 320-Bit Reduction (`c/src/gf2_136.c:57-78`) -/

private theorem mask_ff_testBit :
    ∀ d : Fin 64, (0xFF : UInt64).toNat.testBit d.val = decide (d.val < 8) := by
  decide

private theorem polyOfBits8_and_ff (x : UInt64) :
    polyOfBits 8 (x &&& 0xFF).toNat = polyOfBits 8 x.toNat := by
  apply polyOfBits_eq_of_testBit_eq
  intro d hd
  rw [UInt64.toNat_and, Nat.testBit_and, mask_ff_testBit ⟨d, by omega⟩]
  simp [hd]

private theorem polyOfBits64_split8 (x : UInt64) :
    polyOfBits 64 x.toNat =
      polyOfBits 8 (x &&& 0xFF).toNat + X ^ 8 * polyOfBits 64 (x >>> 8).toNat := by
  have h1 := polyOfBits_split 8 56 x.toNat
  have hsh : (x >>> 8).toNat = x.toNat >>> 8 := by
    rw [UInt64.toNat_shiftRight]; rfl
  have hlt : (x >>> 8).toNat < 2 ^ 56 := by
    simpa using uint64_shiftRight_lt x 8 (by decide)
  rw [polyOfBits8_and_ff, polyOfBits_lt (by omega) hlt, hsh]
  exact h1

private theorem polyOfBits_or_shift8_56 (a b : UInt64) :
    polyOfBits 64 ((a >>> 8) ||| (b <<< 56)).toNat =
      polyOfBits 64 (a >>> 8).toNat + polyOfBits 64 (b <<< 56).toNat := by
  rw [UInt64.toNat_or]
  apply polyOfBits_or_of_disjoint
  intro d hd ⟨ha, hb⟩
  rw [uint64_testBit_shiftLeft b 56 (by decide) d] at hb
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hb
  have hd56 : 56 ≤ d := hb.1.2
  have ha_false : (a >>> 8).toNat.testBit d = false := by
    apply Nat.testBit_lt_two_pow
    calc (a >>> 8).toNat < 2 ^ 56 := by simpa using uint64_shiftRight_lt a 8 (by decide)
      _ ≤ 2 ^ d := Nat.pow_le_pow_right (by omega) hd56
  rw [ha_false] at ha
  exact Bool.noConfusion ha

private theorem mk_polaron128s_X136 :
    AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly
      ((X : Polynomial (ZMod 2)) ^ 136) =
    AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly (1 + X ^ 2 + X ^ 3 + X ^ 5) := by
  rw [← sub_eq_zero, ← map_sub, AdjoinRoot.mk_eq_zero]
  refine ⟨1, ?_⟩
  rw [mul_one, poly_zmod2_sub_eq_add]
  unfold PolaronFormal.Fields.polaron128s_poly
  ring

@[expose] public section

/--
**Theorem 4 (`reduce_271_portable` Exactness, `c/src/gf2_136.c:57-78`):**
For **every** 5-limb 320-bit input `(p0, p1, p2, p3, p4 : UInt64)` (no upper bound on `p4` is
required: `h2 = p4 >>> 8 < 2^56` implies `f2 < 2^61` and `top = f2 >>> 8 < 2^53`, so no left
shift ever overflows `UInt64`), `reduce_271_portable p0 p1 p2 p3 p4` evaluates to the exact
same element of `AdjoinRoot polaron128s_poly` as `polyOf5 p0 p1 p2 p3 p4` and satisfies the
canonical limb invariant `hi.toNat < 256`.
-/
theorem reduce_271_correct (p0 p1 p2 p3 p4 : UInt64) :
    toField (reduce_271_portable p0 p1 p2 p3 p4) =
      AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly (polyOf5 p0 p1 p2 p3 p4) ∧
    (reduce_271_portable p0 p1 p2 p3 p4).hi.toNat < 256 := by
  refine ⟨?_, ?_⟩
  · unfold toField toPoly reduce_271_portable polyOf5
    dsimp only
    set h0 : UInt64 := (p2 >>> 8) ||| (p3 <<< 56)
    set h1 : UInt64 := (p3 >>> 8) ||| (p4 <<< 56)
    set h2 : UInt64 := p4 >>> 8
    set f0_0 : UInt64 := h0 ^^^ (h0 <<< 2) ^^^ (h0 <<< 3) ^^^ (h0 <<< 5)
    set f1 : UInt64 := h1 ^^^ (h1 <<< 2) ^^^ (h1 <<< 3) ^^^ (h1 <<< 5)
                          ^^^ (h0 >>> 62) ^^^ (h0 >>> 61) ^^^ (h0 >>> 59)
    set f2 : UInt64 := h2 ^^^ (h2 <<< 2) ^^^ (h2 <<< 3) ^^^ (h2 <<< 5)
                          ^^^ (h1 >>> 62) ^^^ (h1 >>> 61) ^^^ (h1 >>> 59)
    set top : UInt64 := f2 >>> 8
    set Q : Polynomial (ZMod 2) := 1 + X ^ 2 + X ^ 3 + X ^ 5
    -- Step 1: Decompose `polyOf5` into low 136 bits + `X^136 * H`.
    set H : Polynomial (ZMod 2) :=
      polyOfBits 64 h0.toNat + X ^ 64 * polyOfBits 64 h1.toNat + X ^ 128 * polyOfBits 64 h2.toNat
    have hp2_sp := polyOfBits64_split8 p2
    have hp3_sh := polyOfBits_shiftLeft_add_shiftRight p3 56 (by decide) (by decide)
    have hp4_sh := polyOfBits_shiftLeft_add_shiftRight p4 56 (by decide) (by decide)
    have h56_sub : (64 - (56 : UInt64)) = 8 := rfl
    have h56_n : (56 : UInt64).toNat = 56 := rfl
    rw [h56_sub, h56_n] at hp3_sh hp4_sh
    have hh0 : polyOfBits 64 h0.toNat =
        polyOfBits 64 (p2 >>> 8).toNat + polyOfBits 64 (p3 <<< 56).toNat :=
      polyOfBits_or_shift8_56 p2 p3
    have hh1 : polyOfBits 64 h1.toNat =
        polyOfBits 64 (p3 >>> 8).toNat + polyOfBits 64 (p4 <<< 56).toNat :=
      polyOfBits_or_shift8_56 p3 p4
    have hdecomp :
        polyOfBits 64 p0.toNat + X ^ 64 * polyOfBits 64 p1.toNat +
        X ^ 128 * polyOfBits 64 p2.toNat + X ^ 192 * polyOfBits 64 p3.toNat +
        X ^ 256 * polyOfBits 64 p4.toNat =
        (polyOfBits 64 p0.toNat + X ^ 64 * polyOfBits 64 p1.toNat +
          X ^ 128 * polyOfBits 8 (p2 &&& 0xFF).toNat) + X ^ 136 * H := by
      have hh2 : polyOfBits 64 h2.toNat = polyOfBits 64 (p4 >>> 8).toNat := rfl
      linear_combination X ^ 128 * hp2_sp - X ^ 136 * hh0 - X ^ 200 * hh1 - X ^ 264 * hh2 -
        X ^ 136 * hp3_sh - X ^ 200 * hp4_sh
    -- Step 2: `f0_0 + X^64 * f1 + X^128 * f2 = Q * H`.
    have hh0_2 := polyOfBits_shiftLeft_add_shiftRight h0 2 (by decide) (by decide)
    have hh0_3 := polyOfBits_shiftLeft_add_shiftRight h0 3 (by decide) (by decide)
    have hh0_5 := polyOfBits_shiftLeft_add_shiftRight h0 5 (by decide) (by decide)
    have hh1_2 := polyOfBits_shiftLeft_add_shiftRight h1 2 (by decide) (by decide)
    have hh1_3 := polyOfBits_shiftLeft_add_shiftRight h1 3 (by decide) (by decide)
    have hh1_5 := polyOfBits_shiftLeft_add_shiftRight h1 5 (by decide) (by decide)
    have hh2_lt : h2.toNat < 2 ^ 56 := by simpa [h2] using uint64_shiftRight_lt p4 8 (by decide)
    have hh2_2 := polyOfBits_shiftLeft_of_lt h2 2 (by decide) (lt_of_lt_of_le hh2_lt (by norm_num))
    have hh2_3 := polyOfBits_shiftLeft_of_lt h2 3 (by decide) (lt_of_lt_of_le hh2_lt (by norm_num))
    have hh2_5 := polyOfBits_shiftLeft_of_lt h2 5 (by decide) (lt_of_lt_of_le hh2_lt (by norm_num))
    have h62 : (64 - (2 : UInt64)) = 62 := rfl
    have h61 : (64 - (3 : UInt64)) = 61 := rfl
    have h59 : (64 - (5 : UInt64)) = 59 := rfl
    have h2n : (2 : UInt64).toNat = 2 := rfl
    have h3n : (3 : UInt64).toNat = 3 := rfl
    have h5n : (5 : UInt64).toNat = 5 := rfl
    rw [h62, h2n] at hh0_2 hh1_2
    rw [h61, h3n] at hh0_3 hh1_3
    rw [h59, h5n] at hh0_5 hh1_5
    rw [h2n] at hh2_2; rw [h3n] at hh2_3; rw [h5n] at hh2_5
    have hF_eq :
        polyOfBits 64 f0_0.toNat + X ^ 64 * polyOfBits 64 f1.toNat +
        X ^ 128 * polyOfBits 64 f2.toNat = Q * H := by
      have hf0_p : polyOfBits 64 f0_0.toNat =
          polyOfBits 64 h0.toNat + polyOfBits 64 (h0 <<< 2).toNat +
          polyOfBits 64 (h0 <<< 3).toNat + polyOfBits 64 (h0 <<< 5).toNat := by
        simp only [f0_0, UInt64.toNat_xor, polyOfBits_xor]
      have hf1_p : polyOfBits 64 f1.toNat =
          polyOfBits 64 h1.toNat + polyOfBits 64 (h1 <<< 2).toNat +
          polyOfBits 64 (h1 <<< 3).toNat + polyOfBits 64 (h1 <<< 5).toNat +
          polyOfBits 64 (h0 >>> 62).toNat + polyOfBits 64 (h0 >>> 61).toNat +
          polyOfBits 64 (h0 >>> 59).toNat := by
        simp only [f1, UInt64.toNat_xor, polyOfBits_xor]
      have hf2_p : polyOfBits 64 f2.toNat =
          polyOfBits 64 h2.toNat + polyOfBits 64 (h2 <<< 2).toNat +
          polyOfBits 64 (h2 <<< 3).toNat + polyOfBits 64 (h2 <<< 5).toNat +
          polyOfBits 64 (h1 >>> 62).toNat + polyOfBits 64 (h1 >>> 61).toNat +
          polyOfBits 64 (h1 >>> 59).toNat := by
        simp only [f2, UInt64.toNat_xor, polyOfBits_xor]
      rw [hf0_p, hf1_p, hf2_p]
      linear_combination hh0_2 + hh0_3 + hh0_5 +
        X ^ 64 * (hh1_2 + hh1_3 + hh1_5) +
        X ^ 128 * (hh2_2 + hh2_3 + hh2_5)
    -- Step 3: Split `f2` at bit 8 and fold `top = f2 >>> 8` into `f0`.
    have htop_lt : top.toNat < 2 ^ 56 := by simpa [top] using uint64_shiftRight_lt f2 8 (by decide)
    have htop_2 := polyOfBits_shiftLeft_of_lt top 2 (by decide) (lt_of_lt_of_le htop_lt (by norm_num))
    have htop_3 := polyOfBits_shiftLeft_of_lt top 3 (by decide) (lt_of_lt_of_le htop_lt (by norm_num))
    have htop_5 := polyOfBits_shiftLeft_of_lt top 5 (by decide) (lt_of_lt_of_le htop_lt (by norm_num))
    rw [h2n] at htop_2; rw [h3n] at htop_3; rw [h5n] at htop_5
    have hf2_sp := polyOfBits64_split8 f2
    have hhi_eq : polyOfBits 8 (((p2 ^^^ f2) &&& 0xFF) &&& 0xFF).toNat =
        polyOfBits 8 (p2 &&& 0xFF).toNat + polyOfBits 8 (f2 &&& 0xFF).toNat := by
      rw [polyOfBits8_and_ff, polyOfBits8_and_ff, polyOfBits8_and_ff, polyOfBits8_and_ff,
        UInt64.toNat_xor, polyOfBits_xor]
    -- Combine polynomial identity modulo `polaron128s_poly` (`X^136 ≡ Q`).
    rw [hdecomp, hhi_eq]
    simp only [UInt64.toNat_xor, polyOfBits_xor]
    have hpoly_lhs :
        polyOfBits 64 p0.toNat + (polyOfBits 64 f0_0.toNat +
          (polyOfBits 64 top.toNat + polyOfBits 64 (top <<< 2).toNat +
           polyOfBits 64 (top <<< 3).toNat + polyOfBits 64 (top <<< 5).toNat)) +
        X ^ 64 * (polyOfBits 64 p1.toNat + polyOfBits 64 f1.toNat) +
        X ^ 128 * (polyOfBits 8 (p2 &&& 0xFF).toNat + polyOfBits 8 (f2 &&& 0xFF).toNat) =
        (polyOfBits 64 p0.toNat + X ^ 64 * polyOfBits 64 p1.toNat +
          X ^ 128 * polyOfBits 8 (p2 &&& 0xFF).toNat) +
        Q * H + (Q - X ^ 136) * polyOfBits 64 top.toNat := by
      linear_combination hF_eq - X ^ 128 * hf2_sp + htop_2 + htop_3 + htop_5
    rw [hpoly_lhs]
    have hmkQ : AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly (X ^ 136) =
        AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly Q := mk_polaron128s_X136
    simp only [map_add, map_mul, map_sub, hmkQ]
    ring
  · exact uint64_toNat_and_ff_lt _

end

/-! ## Section 8: `gf2_136_add`, `mul_unreduced_portable`, `gf2_136_mul_portable`,
    `gf2_136_sq_portable`, and `gf2_136_inner_prod_portable` -/

private theorem polyOfBits64_and_ff (x : UInt64) :
    polyOfBits 64 (x &&& 0xFF).toNat = polyOfBits 8 (x &&& 0xFF).toNat :=
  polyOfBits_lt (by omega) (uint64_toNat_and_ff_lt x)

private theorem clmul64_hi_eq_zero_of_lt_256 (a b : UInt64)
    (ha : a.toNat < 256) (hb : b.toNat < 256) :
    polyOfBits 64 (clmul64_ct a b).2.toNat = 0 := by
  have h := clmul64_ct_correct a b
  dsimp only at h
  ext k
  have hk_coeff := congrArg (fun p => p.coeff (64 + k)) h
  rw [Polynomial.coeff_add, coeff_polyOfBits, coeff_X_pow_mul_polyOfBits] at hk_coeff
  have hlo0 : ¬(64 + k < 64 ∧ (clmul64_ct a b).1.toNat.testBit (64 + k) = true) := by omega
  rw [ite_eq_right_iff.mpr (fun hc => absurd hc hlo0), zero_add] at hk_coeff
  have hsub : 64 + k - 64 = k := by omega
  have hle : 64 ≤ 64 + k := by omega
  simp only [hle, hsub, true_and] at hk_coeff
  rw [← coeff_polyOfBits 64 (clmul64_ct a b).2.toNat k] at hk_coeff
  rw [hk_coeff, Polynomial.coeff_zero, Polynomial.coeff_mul]
  apply Finset.sum_eq_zero
  intro p hp
  have hsum : p.1 + p.2 = 64 + k := Finset.mem_antidiagonal.mp hp
  rw [coeff_polyOfBits, coeff_polyOfBits]
  by_cases hp1 : p.1 < 8
  · have hp2 : 8 ≤ p.2 := by omega
    have htb : b.toNat.testBit p.2 = false := by
      apply Nat.testBit_lt_two_pow
      calc b.toNat < 2 ^ 8 := hb
        _ ≤ 2 ^ p.2 := Nat.pow_le_pow_right (by omega) hp2
    simp [htb]
  · have htb : a.toNat.testBit p.1 = false := by
      apply Nat.testBit_lt_two_pow
      calc a.toNat < 2 ^ 8 := ha
        _ ≤ 2 ^ p.1 := Nat.pow_le_pow_right (by omega) (by omega)
    simp [htb]

private theorem mul_unreduced_portable_correct (a b : GF2_136) :
    let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
    polyOf5 p0 p1 p2 p3 p4 = toPoly a * toPoly b := by
  unfold mul_unreduced_portable polyOf5 toPoly
  dsimp only
  set a0 : UInt64 := a.lo
  set a1 : UInt64 := a.mid
  set a2 : UInt64 := a.hi &&& 0xFF
  set b0 : UInt64 := b.lo
  set b1 : UInt64 := b.mid
  set b2 : UInt64 := b.hi &&& 0xFF
  set A0 := polyOfBits 64 a0.toNat
  set A1 := polyOfBits 64 a1.toNat
  set A2 := polyOfBits 64 a2.toNat
  set B0 := polyOfBits 64 b0.toNat
  set B1 := polyOfBits 64 b1.toNat
  set B2 := polyOfBits 64 b2.toNat
  have hA2 : polyOfBits 8 a2.toNat = A2 := (polyOfBits64_and_ff a.hi).symm
  have hB2 : polyOfBits 8 b2.toNat = B2 := (polyOfBits64_and_ff b.hi).symm
  have hm0  := clmul64_ct_correct a0 b0
  have hm1  := clmul64_ct_correct a1 b1
  have hm2  := clmul64_ct_correct a2 b2
  have hm01 := clmul64_ct_correct (a0 ^^^ a1) (b0 ^^^ b1)
  have hm02 := clmul64_ct_correct (a0 ^^^ a2) (b0 ^^^ b2)
  have hm12 := clmul64_ct_correct (a1 ^^^ a2) (b1 ^^^ b2)
  have hm2h : polyOfBits 64 (clmul64_ct a2 b2).2.toNat = 0 :=
    clmul64_hi_eq_zero_of_lt_256 a2 b2 (uint64_toNat_and_ff_lt a.hi) (uint64_toNat_and_ff_lt b.hi)
  dsimp only at hm0 hm1 hm2 hm01 hm02 hm12
  simp only [UInt64.toNat_xor, polyOfBits_xor] at hm01 hm02 hm12 ⊢
  rw [hA2, hB2]
  have h2 := zmod2_two_eq_zero
  linear_combination
    hm0 +
    X ^ 64 * (hm01 + hm0 + hm1) +
    X ^ 128 * (hm02 + hm0 + hm2 + hm1) +
    X ^ 192 * (hm12 + hm1 + hm2) +
    X ^ 256 * (hm2 - X ^ 64 * hm2h) +
    (X ^ 64 * (A0 * B0 + A1 * B1) +
     X ^ 128 * (A0 * B0 + A2 * B2) +
     X ^ 192 * (A1 * B1 + A2 * B2)) * h2

private theorem inner_prod_foldl_correct
    (init : UInt64 × UInt64 × UInt64 × UInt64 × UInt64)
    (pairs : List (GF2_136 × GF2_136)) :
    let res := pairs.foldl
      (fun (acc0, acc1, acc2, acc3, acc4) (a, b) =>
        let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
        (acc0 ^^^ p0, acc1 ^^^ p1, acc2 ^^^ p2, acc3 ^^^ p3, acc4 ^^^ p4))
      init
    polyOf5 res.1 res.2.1 res.2.2.1 res.2.2.2.1 res.2.2.2.2 =
      polyOf5 init.1 init.2.1 init.2.2.1 init.2.2.2.1 init.2.2.2.2 +
        (pairs.map (fun p => toPoly p.1 * toPoly p.2)).sum := by
  induction pairs generalizing init with
  | nil => simp
  | cons hd tl ih =>
    rcases init with ⟨acc0, acc1, acc2, acc3, acc4⟩
    rcases hd with ⟨a, b⟩
    simp only [List.foldl_cons, List.map_cons, List.sum_cons]
    have hstep := ih (
      let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
      (acc0 ^^^ p0, acc1 ^^^ p1, acc2 ^^^ p2, acc3 ^^^ p3, acc4 ^^^ p4))
    rw [hstep]
    have hmul := mul_unreduced_portable_correct a b
    dsimp only at hmul ⊢
    have hadd :
        polyOf5
          (acc0 ^^^ (mul_unreduced_portable a b).1)
          (acc1 ^^^ (mul_unreduced_portable a b).2.1)
          (acc2 ^^^ (mul_unreduced_portable a b).2.2.1)
          (acc3 ^^^ (mul_unreduced_portable a b).2.2.2.1)
          (acc4 ^^^ (mul_unreduced_portable a b).2.2.2.2) =
        polyOf5 acc0 acc1 acc2 acc3 acc4 +
        polyOf5
          (mul_unreduced_portable a b).1
          (mul_unreduced_portable a b).2.1
          (mul_unreduced_portable a b).2.2.1
          (mul_unreduced_portable a b).2.2.2.1
          (mul_unreduced_portable a b).2.2.2.2 := by
      unfold polyOf5
      simp only [UInt64.toNat_xor, polyOfBits_xor]
      ring
    rw [hadd, hmul, add_assoc]

private theorem map_list_sum_adjoinRoot (ps : List (Polynomial (ZMod 2))) :
    AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly ps.sum =
      (ps.map (AdjoinRoot.mk PolaronFormal.Fields.polaron128s_poly)).sum := by
  induction ps with
  | nil => simp
  | cons p ps ih => simp [map_add, ih]

@[expose] public section

/--
**Theorem 5 (`gf2_136_add` Exactness, `c/src/gf2_136.h:23-29`):**
For all `a b : GF2_136`, `gf2_136_add a b` computes `toField a + toField b` in
`AdjoinRoot polaron128s_poly` and preserves the canonical limb bound `hi.toNat < 256`.
-/
theorem gf2_136_add_correct (a b : GF2_136) :
    toField (gf2_136_add a b) = toField a + toField b ∧
    (gf2_136_add a b).hi.toNat < 256 := by
  refine ⟨?_, ?_⟩
  · unfold toField toPoly gf2_136_add
    dsimp only
    rw [← map_add]
    congr 1
    rw [polyOfBits8_and_ff, polyOfBits8_and_ff, polyOfBits8_and_ff, polyOfBits8_and_ff]
    simp only [UInt64.toNat_xor, polyOfBits_xor]
    ring
  · exact uint64_toNat_and_ff_lt _

/--
**Theorem 6 (`gf2_136_mul_portable` Exactness, `c/src/gf2_136.c:80-113`):**
For all `a b : GF2_136` (zero preconditions), `gf2_136_mul_portable a b` computes
`toField a * toField b` in `AdjoinRoot polaron128s_poly` and outputs `hi.toNat < 256`.
-/
theorem gf2_136_mul_portable_correct (a b : GF2_136) :
    toField (gf2_136_mul_portable a b) = toField a * toField b ∧
    (gf2_136_mul_portable a b).hi.toNat < 256 := by
  unfold gf2_136_mul_portable
  dsimp only
  have hred := reduce_271_correct
    (mul_unreduced_portable a b).1
    (mul_unreduced_portable a b).2.1
    (mul_unreduced_portable a b).2.2.1
    (mul_unreduced_portable a b).2.2.2.1
    (mul_unreduced_portable a b).2.2.2.2
  refine ⟨?_, hred.2⟩
  rw [hred.1]
  have hmul := mul_unreduced_portable_correct a b
  dsimp only at hmul
  rw [hmul, map_mul]
  rfl

/--
**Theorem 7 (`gf2_136_sq_portable` Exactness, `c/src/gf2_136.c:115-122`):**
For all `a : GF2_136` (zero preconditions), `gf2_136_sq_portable a` computes `(toField a) ^ 2`
in `AdjoinRoot polaron128s_poly` and outputs `hi.toNat < 256`.
-/
theorem gf2_136_sq_portable_correct (a : GF2_136) :
    toField (gf2_136_sq_portable a) = (toField a) ^ 2 ∧
    (gf2_136_sq_portable a).hi.toNat < 256 := by
  unfold gf2_136_sq_portable
  dsimp only
  have hred := reduce_271_correct
    (spread32 a.lo.toUInt32)
    (spread32 (a.lo >>> 32).toUInt32)
    (spread32 a.mid.toUInt32)
    (spread32 (a.mid >>> 32).toUInt32)
    (spread32 (a.hi &&& 0xFF).toUInt32)
  refine ⟨?_, hred.2⟩
  rw [hred.1]
  unfold toField
  rw [← map_pow]
  congr 1
  unfold polyOf5 toPoly
  rw [spread32_correct, spread32_correct, spread32_correct, spread32_correct, spread32_correct]
  have hhi : polyOfBits 32 (a.hi &&& 0xFF).toUInt32.toNat = polyOfBits 8 (a.hi &&& 0xFF).toNat := by
    have hlt : (a.hi &&& 0xFF).toNat < 256 := uint64_toNat_and_ff_lt a.hi
    have hu32 : (a.hi &&& 0xFF).toUInt32.toNat = (a.hi &&& 0xFF).toNat := by
      rw [UInt64.toNat_toUInt32]
      exact Nat.mod_eq_of_lt (by omega)
    rw [hu32]
    exact polyOfBits_lt (by omega) hlt
  rw [hhi, polyOfBits64_split32 a.lo, polyOfBits64_split32 a.mid]
  simp only [poly_zmod2_add_sq, mul_pow]
  ring

/--
**Theorem 8 (`gf2_136_inner_prod_portable` Exactness, `c/src/gf2_136.c:164-174`):**
For any list `pairs : List (GF2_136 × GF2_136)` (zero preconditions), the deferred 5-limb XOR
accumulation + single final reduction `gf2_136_inner_prod_portable pairs` computes the exact
inner product `∑ (a, b) ∈ pairs, toField a * toField b` in `AdjoinRoot polaron128s_poly`
and outputs `hi.toNat < 256`.
-/
theorem gf2_136_inner_prod_correct (pairs : List (GF2_136 × GF2_136)) :
    toField (gf2_136_inner_prod_portable pairs) =
      (pairs.map (fun p => toField p.1 * toField p.2)).sum ∧
    (gf2_136_inner_prod_portable pairs).hi.toNat < 256 := by
  unfold gf2_136_inner_prod_portable
  dsimp only
  set acc := pairs.foldl
    (fun (acc0, acc1, acc2, acc3, acc4) (a, b) =>
      let (p0, p1, p2, p3, p4) := mul_unreduced_portable a b
      (acc0 ^^^ p0, acc1 ^^^ p1, acc2 ^^^ p2, acc3 ^^^ p3, acc4 ^^^ p4))
    (0, 0, 0, 0, 0)
  have hred := reduce_271_correct acc.1 acc.2.1 acc.2.2.1 acc.2.2.2.1 acc.2.2.2.2
  refine ⟨?_, hred.2⟩
  rw [hred.1]
  have hfold := inner_prod_foldl_correct (0, 0, 0, 0, 0) pairs
  dsimp only at hfold
  have h0 : polyOf5 0 0 0 0 0 = 0 := by
    unfold polyOf5
    simp [polyOfBits_zero]
  rw [hfold, h0, zero_add, map_list_sum_adjoinRoot, List.map_map]
  exact congrArg List.sum (List.map_congr_left fun p _ => by
    simp only [Function.comp_apply, map_mul, toField])

end

end GF2_136

end PolaronFormal
