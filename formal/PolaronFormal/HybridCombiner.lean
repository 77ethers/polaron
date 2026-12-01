module

public import Mathlib.Data.Finset.Card
public import Mathlib.Data.Fintype.Card
public import Mathlib.Data.Rat.Defs
import Mathlib.Tactic

/-!
# Machine-Checked Non-Separable Hybrid Combiner Theorem (`SPEC.md` §5, Paper Theorem 3)

Formalizes the `Ed25519 + Polaron-128{f,s}` non-separable, domain-separated,
public-key-bound composite signature scheme and proves:
1. `hybrid_euf_cma_reduction`: Any valid hybrid forgery on a fresh message `m* ∉ Q`
   either exhibits an explicit hash collision `H(m) = H(m*)` (`m ≠ m*`) OR yields
   simultaneous EUF-CMA forgeries against **both** Ed25519 and Polaron on the
   domain-separated, PK-bound transcript `M'`.
2. `hybrid_domain_and_pk_separation`: Distinct profile domains (`128f` vs `128s`)
   or distinct public keys produce strictly disjoint composite transcripts, ruling
   out cross-protocol signature stripping and key-substitution attacks.
3. `hybrid_advantage_bound`: On any finite sample space of adversary coins,
   `Pr[ForgeHybrid] ≤ min(Pr[ForgeEd], Pr[ForgePQ]) + Pr[HashColl]`.
-/

namespace PolaronFormal.HybridCombiner

@[expose] public section

/-- Normative `SPEC.md` §5.2 fixed-layout composite message `M' = DOM || pk_ed || pk_pq || H(msg)`. -/
structure CompositeTranscript (Dom PkEd PkPQ Digest : Type*) where
  dom    : Dom
  pkEd   : PkEd
  pkPQ   : PkPQ
  digest : Digest
  deriving DecidableEq

/-- Abstract signature scheme interface (`verify pk msg sig`). -/
structure SigScheme (Pk Msg Sig : Type*) where
  verify : Pk → Msg → Sig → Prop

/-- Construct the non-separable composite transcript `M'` for message `m`. -/
def mkTranscript {Dom PkEd PkPQ Msg Digest : Type*}
    (H : Msg → Digest) (dom : Dom) (pkEd : PkEd) (pkPQ : PkPQ) (m : Msg) :
    CompositeTranscript Dom PkEd PkPQ Digest :=
  ⟨dom, pkEd, pkPQ, H m⟩

/-- Strict AND-verification for the Hybrid Composite (`SPEC.md` §5.3). -/
def hybridVerify {Dom PkEd PkPQ Msg Digest SigEd SigPQ : Type*}
    (ed : SigScheme PkEd (CompositeTranscript Dom PkEd PkPQ Digest) SigEd)
    (pq : SigScheme PkPQ (CompositeTranscript Dom PkEd PkPQ Digest) SigPQ)
    (H : Msg → Digest) (dom : Dom)
    (pk : PkEd × PkPQ) (m : Msg) (sig : SigEd × SigPQ) : Prop :=
  let t := mkTranscript H dom pk.1 pk.2 m
  ed.verify pk.1 t sig.1 ∧ pq.verify pk.2 t sig.2

/-- A valid EUF-CMA forgery against `S` relative to a set `Q` of queried messages. -/
def IsEufForgery {Pk Msg Sig : Type*}
    (S : SigScheme Pk Msg Sig) (pk : Pk) (Q : Set Msg) (m : Msg) (sig : Sig) : Prop :=
  m ∉ Q ∧ S.verify pk m sig

/-- Explicit collision in the message pre-hash `H = SHA3-256("POLARON-HYBRID-MSG" || ·)`. -/
def IsHashCollision {Msg Digest : Type*} (H : Msg → Digest) (m1 m2 : Msg) : Prop :=
  m1 ≠ m2 ∧ H m1 = H m2

/--
**Domain & Public-Key Separation:**
Two composite transcripts are equal if and only if they agree on the profile domain,
the Ed25519 public key, the Polaron public key, AND the message digest.
-/
theorem hybrid_domain_and_pk_separation {Dom PkEd PkPQ Msg Digest : Type*}
    (H : Msg → Digest) (dom₁ dom₂ : Dom) (pkEd₁ pkEd₂ : PkEd) (pkPQ₁ pkPQ₂ : PkPQ) (m₁ m₂ : Msg) :
    mkTranscript H dom₁ pkEd₁ pkPQ₁ m₁ = mkTranscript H dom₂ pkEd₂ pkPQ₂ m₂ ↔
      dom₁ = dom₂ ∧ pkEd₁ = pkEd₂ ∧ pkPQ₁ = pkPQ₂ ∧ H m₁ = H m₂ := by
  simp only [mkTranscript, CompositeTranscript.mk.injEq]

/--
**Theorem 3a (Exact Non-Separable EUF-CMA Combiner Reduction):**
Suppose an adversary produces a valid hybrid forgery `(m*, (sigEd*, sigPQ*))` for
`m* ∉ Q` under `(dom, pkEd, pkPQ)`. Let `Q' = mkTranscript H dom pkEd pkPQ '' Q` be
the exact set of composite transcripts signed by the component oracles. Then **either**:
- `∃ m ∈ Q, IsHashCollision H m m*` (breaks SHA3-256 collision resistance), **or**
- `sigEd*` is a valid EUF-CMA forgery on `M'*` against Ed25519 **AND**
  `sigPQ*` is a valid EUF-CMA forgery on `M'*` against Polaron!
-/
theorem hybrid_euf_cma_reduction {Dom PkEd PkPQ Msg Digest SigEd SigPQ : Type*}
    (ed : SigScheme PkEd (CompositeTranscript Dom PkEd PkPQ Digest) SigEd)
    (pq : SigScheme PkPQ (CompositeTranscript Dom PkEd PkPQ Digest) SigPQ)
    (H : Msg → Digest) (dom : Dom) (pkEd : PkEd) (pkPQ : PkPQ)
    (Q : Set Msg) (mStar : Msg) (sigEd : SigEd) (sigPQ : SigPQ)
    (hFresh : mStar ∉ Q)
    (hValid : hybridVerify ed pq H dom (pkEd, pkPQ) mStar (sigEd, sigPQ)) :
    (∃ m ∈ Q, IsHashCollision H m mStar) ∨
      (IsEufForgery ed pkEd (mkTranscript H dom pkEd pkPQ '' Q)
          (mkTranscript H dom pkEd pkPQ mStar) sigEd ∧
       IsEufForgery pq pkPQ (mkTranscript H dom pkEd pkPQ '' Q)
          (mkTranscript H dom pkEd pkPQ mStar) sigPQ) := by
  by_cases hHit : mkTranscript H dom pkEd pkPQ mStar ∈ mkTranscript H dom pkEd pkPQ '' Q
  · left
    rcases hHit with ⟨m, hmQ, heq⟩
    have hne : m ≠ mStar := fun h => hFresh (h ▸ hmQ)
    have hdig : H m = H mStar := ((hybrid_domain_and_pk_separation H _ _ _ _ _ _ _ _).mp heq).2.2.2
    exact ⟨m, hmQ, hne, hdig⟩
  · right
    exact ⟨⟨hHit, hValid.1⟩, ⟨hHit, hValid.2⟩⟩

/--
**Theorem 3b (Quantitative Advantage Bound — Paper Theorem 3):**
For any finite probability space `Ω` (uniform over adversary/challenger coins) and events
`E_hyb`, `E_ed`, `E_pq`, `E_coll` satisfying the reduction implication
`E_hyb ⊆ (E_ed ∩ E_pq) ∪ E_coll`:
```
  Pr[E_hyb] ≤ min(Pr[E_ed], Pr[E_pq]) + Pr[E_coll].
```
-/
theorem hybrid_advantage_bound {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (E_hyb E_ed E_pq E_coll : Finset Ω)
    (hRed : ∀ ω ∈ E_hyb, (ω ∈ E_ed ∧ ω ∈ E_pq) ∨ ω ∈ E_coll) :
    (E_hyb.card : ℚ) / (Fintype.card Ω : ℚ)
      ≤ min ((E_ed.card : ℚ) / (Fintype.card Ω : ℚ))
            ((E_pq.card : ℚ) / (Fintype.card Ω : ℚ))
        + (E_coll.card : ℚ) / (Fintype.card Ω : ℚ) := by
  have hcard_le : ∀ A : Finset Ω, (∀ ω ∈ E_hyb, ω ∈ A ∨ ω ∈ E_coll) →
      E_hyb.card ≤ A.card + E_coll.card := fun A hA => by
    have hsub : E_hyb ⊆ A ∪ E_coll := fun ω hω => Finset.mem_union.mpr (hA ω hω)
    exact (Finset.card_le_card hsub).trans (Finset.card_union_le A E_coll)
  have h1 : E_hyb.card ≤ E_ed.card + E_coll.card :=
    hcard_le E_ed fun ω hω => (hRed ω hω).imp And.left id
  have h2 : E_hyb.card ≤ E_pq.card + E_coll.card :=
    hcard_le E_pq fun ω hω => (hRed ω hω).imp And.right id
  have hN : (0 : ℚ) ≤ (Fintype.card Ω : ℚ) := Nat.cast_nonneg _
  rcases le_total ((E_ed.card : ℚ) / (Fintype.card Ω : ℚ))
      ((E_pq.card : ℚ) / (Fintype.card Ω : ℚ)) with hle | hle
  · rw [min_eq_left hle, ← add_div]
    have h1q : (E_hyb.card : ℚ) ≤ (E_ed.card : ℚ) + (E_coll.card : ℚ) := by exact_mod_cast h1
    exact div_le_div_of_nonneg_right h1q hN
  · rw [min_eq_right hle, ← add_div]
    have h2q : (E_hyb.card : ℚ) ≤ (E_pq.card : ℚ) + (E_coll.card : ℚ) := by exact_mod_cast h2
    exact div_le_div_of_nonneg_right h2q hN

end

end PolaronFormal.HybridCombiner
