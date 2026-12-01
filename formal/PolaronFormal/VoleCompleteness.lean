module

public import Mathlib.Algebra.BigOperators.Group.Finset.Basic
public import Mathlib.Algebra.BigOperators.Ring.Finset
public import Mathlib.Algebra.CharP.Defs
import Mathlib.Tactic

/-!
# Algebraic Polar Bilinear Identity & VOLE-in-the-Head Completeness (`SPEC.md` §3–§4, Paper Eq. 2)

Proves over **any** commutative ring `R` (instantiated to `K_128f = F_251[X]/(X^17+X+14)`
for `Polaron-128f` and `K_128s = GF(2^136)` for `Polaron-128s`) that:
1. `polar_identity`: `Q(x + y) = Q(x) + Q(y) + B(x, y)`.
2. `vole_single_axis_identity`: Under `Q_i = V_i + Δ * s_i`,
   `Q_k(Q) + Δ * (H_k · Q) - Δ^2 * v_k = Q_k(V) + Δ * (B_k(V, s) + H_k · V) + Δ^2 * (G_k(s) - v_k)`.
3. `voleith_compressed_completeness`: Any honest witness `s` satisfying `G_k(s) = v_k`
   for all axes `k` satisfies the exact VOLEitH verification equation `A0_tilde' = A0_tilde`.
4. `voleith_char2_completeness`: Explicit XOR (`+`) verifier equation for `Polaron-128s`
   in characteristic 2 (`SPEC.md` §4.6).
-/

namespace PolaronFormal.VoleCompleteness

@[expose] public section

variable {R : Type*} [CommRing R]

/-- Quadratic part `Q_J(x) = ∑_{i, j} J_{i,j} x_i x_j` (upper-triangular coupling tensors
    are represented by setting `J i j = 0` for `j < i` or `j ≤ i`). -/
def quadForm {n : ℕ} (J : Fin n → Fin n → R) (x : Fin n → R) : R :=
  ∑ i : Fin n, ∑ j : Fin n, J i j * (x i * x j)

/-- Associated polar bilinear form `B_J(x, y) = ∑_{i, j} J_{i,j} (x_i y_j + y_i x_j)`. -/
def polarBilinear {n : ℕ} (J : Fin n → Fin n → R) (x y : Fin n → R) : R :=
  ∑ i : Fin n, ∑ j : Fin n, J i j * (x i * y j + y i * x j)

/-- Linear part `H · x = ∑_i H_i x_i`. -/
def linForm {n : ℕ} (H : Fin n → R) (x : Fin n → R) : R :=
  ∑ i : Fin n, H i * x i

/-- Full Polaron directional conductivity operator `G(s) = H · s + Q_J(s)`. -/
def crystalOp {n : ℕ} (H : Fin n → R) (J : Fin n → Fin n → R) (s : Fin n → R) : R :=
  linForm H s + quadForm J s

/-- Exact polar bilinear identity: `Q_J(x + y) = Q_J(x) + Q_J(y) + B_J(x, y)`. -/
theorem polar_identity {n : ℕ} (J : Fin n → Fin n → R) (x y : Fin n → R) :
    quadForm J (fun i => x i + y i)
      = quadForm J x + quadForm J y + polarBilinear J x y := by
  unfold quadForm polarBilinear
  have hterm : ∀ i j : Fin n,
      J i j * ((x i + y i) * (x j + y j))
        = J i j * (x i * x j) + J i j * (y i * y j) + J i j * (x i * y j + y i * x j) := by
    intro i j; ring
  simp_rw [hterm, Finset.sum_add_distrib]

/-- Scalar homogeneity of `quadForm`: `Q_J(Δ · s) = Δ^2 · Q_J(s)`. -/
theorem quadForm_smul {n : ℕ} (J : Fin n → Fin n → R) (Δ : R) (s : Fin n → R) :
    quadForm J (fun i => Δ * s i) = Δ ^ 2 * quadForm J s := by
  unfold quadForm
  rw [Finset.mul_sum]
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [Finset.mul_sum]
  refine Finset.sum_congr rfl fun j _ => ?_
  ring

/-- Scalar linearity of `polarBilinear` in its second argument. -/
theorem polarBilinear_smul_right {n : ℕ} (J : Fin n → Fin n → R) (V : Fin n → R) (Δ : R) (s : Fin n → R) :
    polarBilinear J V (fun i => Δ * s i) = Δ * polarBilinear J V s := by
  unfold polarBilinear
  rw [Finset.mul_sum]
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [Finset.mul_sum]
  refine Finset.sum_congr rfl fun j _ => ?_
  ring

/-- Linearity of `linForm` on VOLE vectors `Q = V + Δ · s`. -/
theorem linForm_vole {n : ℕ} (H V s : Fin n → R) (Δ : R) :
    linForm H (fun i => V i + Δ * s i) = linForm H V + Δ * linForm H s := by
  unfold linForm
  have hterm : ∀ i : Fin n, H i * (V i + Δ * s i) = H i * V i + Δ * (H i * s i) := by
    intro i; ring
  simp_rw [hterm, Finset.sum_add_distrib, ← Finset.mul_sum]

/--
**Main Algebraic Identity (Paper Eq. 2):**
For any VOLE correlation `Q = V + Δ · s` over any commutative ring `R`,
```
Q_J(Q) + Δ (H · Q) - Δ^2 v
  = Q_J(V) + Δ (B_J(V, s) + H · V) + Δ^2 (G(s) - v).
```
-/
theorem vole_single_axis_identity {n : ℕ}
    (H : Fin n → R) (J : Fin n → Fin n → R)
    (Q V s : Fin n → R) (Δ v : R)
    (hQ : ∀ i, Q i = V i + Δ * s i) :
    quadForm J Q + Δ * linForm H Q - Δ ^ 2 * v
      = quadForm J V
        + Δ * (polarBilinear J V s + linForm H V)
        + Δ ^ 2 * (crystalOp H J s - v) := by
  have hQf : Q = fun i => V i + Δ * s i := funext hQ
  rw [hQf, polar_identity, quadForm_smul, polarBilinear_smul_right, linForm_vole]
  unfold crystalOp
  ring

/--
**Compressed VOLEitH Completeness (Paper Theorem 1, Part 1):**
Given `m` crystal axes `(H_k, J_k, v_k)`, random combination weights `γ_k ∈ R`,
VOLE correlations `Q_i = V_i + Δ · s_i` and mask VOLE `Q_star = V_star + Δ · u_star`,
if the prover holds a valid witness `s` (`∀ k, crystalOp (H k) (J k) s = v k`),
then the verifier's reconstructed `A0_tilde'` equals the prover's committed `A0_tilde`
identically.
-/
theorem voleith_compressed_completeness {n m : ℕ}
    (H : Fin m → Fin n → R) (J : Fin m → Fin n → Fin n → R) (v : Fin m → R)
    (γ : Fin m → R)
    (Q V s : Fin n → R) (Q_star V_star u_star Δ : R)
    (hQ : ∀ i, Q i = V i + Δ * s i)
    (hMask : Q_star = V_star + Δ * u_star)
    (hWitness : ∀ k : Fin m, crystalOp (H k) (J k) s = v k) :
    let A1_tilde : R :=
      (∑ k : Fin m, γ k * (polarBilinear (J k) V s + linForm (H k) V)) + u_star
    let A0_tilde : R :=
      (∑ k : Fin m, γ k * quadForm (J k) V) + V_star
    let A0_tilde_ver : R :=
      (∑ k : Fin m, γ k * (quadForm (J k) Q + Δ * linForm (H k) Q - Δ ^ 2 * v k))
        + Q_star - Δ * A1_tilde
    A0_tilde_ver = A0_tilde := by
  intro A1_tilde A0_tilde A0_tilde_ver
  dsimp only [A0_tilde_ver, A1_tilde, A0_tilde]
  have hsum :
      (∑ k : Fin m, γ k * (quadForm (J k) Q + Δ * linForm (H k) Q - Δ ^ 2 * v k))
        = (∑ k : Fin m, γ k * quadForm (J k) V)
          + Δ * (∑ k : Fin m, γ k * (polarBilinear (J k) V s + linForm (H k) V)) := by
    have hterm : ∀ k : Fin m,
        γ k * (quadForm (J k) Q + Δ * linForm (H k) Q - Δ ^ 2 * v k)
          = γ k * quadForm (J k) V
            + Δ * (γ k * (polarBilinear (J k) V s + linForm (H k) V)) := by
      intro k
      rw [vole_single_axis_identity (H k) (J k) Q V s Δ (v k) hQ, hWitness k]
      ring
    simp_rw [hterm, Finset.sum_add_distrib, ← Finset.mul_sum]
  rw [hsum, hMask]
  ring

/--
**Characteristic-2 Specialization (`Polaron-128s` over `GF(2^136)`, `SPEC.md` §4.6):**
In characteristic 2 (`a + a = 0`, so `-x = x`), the verifier's pure-XOR equation
`∑_k γ_k (Q_k(Q) + Δ (H_k·Q) + Δ^2 v_k) + Q_star + Δ A1_tilde = A0_tilde` holds identically.
-/
theorem voleith_char2_completeness {n m : ℕ} [CharP R 2]
    (H : Fin m → Fin n → R) (J : Fin m → Fin n → Fin n → R) (v : Fin m → R)
    (γ : Fin m → R)
    (Q V s : Fin n → R) (Q_star V_star u_star Δ : R)
    (hQ : ∀ i, Q i = V i + Δ * s i)
    (hMask : Q_star = V_star + Δ * u_star)
    (hWitness : ∀ k : Fin m, crystalOp (H k) (J k) s = v k) :
    let A1_tilde : R :=
      (∑ k : Fin m, γ k * (polarBilinear (J k) V s + linForm (H k) V)) + u_star
    let A0_tilde : R :=
      (∑ k : Fin m, γ k * quadForm (J k) V) + V_star
    (∑ k : Fin m, γ k * (quadForm (J k) Q + Δ * linForm (H k) Q + Δ ^ 2 * v k))
      + Q_star + Δ * A1_tilde = A0_tilde := by
  have hneg : ∀ x : R, -x = x := fun x => by
    have h2 : x + x = 0 := CharTwo.add_self_eq_zero x
    calc -x = -x + (x + x) := by rw [h2, add_zero]
      _ = (-x + x) + x := by rw [add_assoc]
      _ = x := by rw [neg_add_cancel, zero_add]
  have hbase := voleith_compressed_completeness H J v γ Q V s Q_star V_star u_star Δ hQ hMask hWitness
  simpa [sub_eq_add_neg, hneg] using hbase

end

end PolaronFormal.VoleCompleteness
