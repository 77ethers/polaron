#!/usr/bin/env python3
"""
Polaron Reproducible Algebraic & VOLEitH Security Estimator (Zero Dependencies).

Computes conservative (attacker-favorable) concrete classical and quantum security
estimates for unstructured Multivariate Quadratic (MQ) systems over F_q (q > 2)
and F_2 (with Boolean field equations x_i^2 = x_i), alongside VOLE-in-the-Head
(VOLEitH) Fiat-Shamir soundness bounds and exact public-key / signature byte sizes.

Implemented Attack Families:
  1. Semi-regular Hilbert-series degree of regularity D_reg(n, m, q)
  2. Bettale-Faugere-Perret Hybrid F4/F5 (omega in {2.0, 2.37155, 2.807})
  3. Block-Wiedemann XL (sparse Macaulay linear algebra)
  4. Joux-Vitse Crossbred (exact (k, D, d) linearization submatrix search)
  5. BooleanSolve (Bardet et al., J. Complexity 2013) & Dinur (EUROCRYPT 2021) [F_2]
  6. Quantum Grover brute-force, Grover-Hybrid-F4, Grover-Wiedemann-XL, Grover-BooleanSolve
  7. VOLEitH Fiat-Shamir one-shot & Kales-Zaverucha splitting soundness (classical & QROM)

Usage:
  python3 research/security_estimator.py            # full NIST Level 1/3/5 report
  python3 research/security_estimator.py --json     # machine-readable JSON output
  python3 research/security_estimator.py --verify   # assert NIST security margins hold
"""

from __future__ import annotations

import argparse
import functools
import json
import math
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple


# =============================================================================
# Combinatorics & Semi-Regular Hilbert Series
# =============================================================================

def log2_binom(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -1e18
    if k == 0 or k == n:
        return 0.0
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2.0)


@functools.lru_cache(maxsize=None)
def log2_sum_binom(n: int, d: int) -> float:
    """Exact log2(sum_{i=0}^{d} C(n, i)) for F_2 monomial counts up to degree d."""
    if d < 0:
        return -1e18
    d = min(d, n)
    total = 0
    for i in range(d + 1):
        total += math.comb(n, i)
    return math.log2(total) if total > 0 else -1e18


def log2_monomials(n: int, d: int, q: int) -> float:
    """Log2 number of monomials of degree <= d in n variables over F_q."""
    if d < 0:
        return -1e18
    if q == 2:
        return log2_sum_binom(n, d)
    # For large q > d, field equations x^q = x do not reduce degree-<=d monomials.
    return log2_binom(n + d, d)


@functools.lru_cache(maxsize=None)
def hilbert_series_coeffs(n: int, m: int, q: int, max_d: int) -> Tuple[int, ...]:
    """
    Exact power-series expansion of the semi-regular MQ Hilbert series:
      - q == 2 (Boolean field eqs x_i^2 = x_i): H(t) = (1 + t)^n / (1 + t^2)^m
      - q > 2  (q >> d):                        H(t) = (1 - t^2)^m / (1 - t)^n
    """
    c = [0] * (max_d + 1)
    c[0] = 1
    if q == 2:
        for _ in range(n):
            for i in range(max_d, 0, -1):
                c[i] += c[i - 1]
        for _ in range(m):
            for i in range(2, max_d + 1):
                c[i] -= c[i - 2]
    else:
        for _ in range(m):
            for i in range(max_d, 1, -1):
                c[i] -= c[i - 2]
        for _ in range(n):
            for i in range(1, max_d + 1):
                c[i] += c[i - 1]
    return tuple(c)


@functools.lru_cache(maxsize=None)
def semi_regular_dreg(n: int, m: int, q: int) -> int:
    """Degree of regularity D_reg = first d >= 1 with [t^d] H(t) <= 0."""
    if n <= 0:
        return 1
    # Adaptive bound: D_reg for square/overdetermined MQ is far below n; double if needed.
    max_d = min(n + 4, 48 if q == 2 else 64)
    while True:
        c = hilbert_series_coeffs(n, m, q, max_d)
        for d in range(1, max_d + 1):
            if c[d] <= 0:
                return d
        if max_d >= n + 4:
            return max_d
        max_d = min(n + 4, max_d * 2)


def field_mul_gates(q: int) -> float:
    """
    Conservative bit-gate cost of a single F_q multiplication (NIST convention):
      - F_2: 1 AND gate (plus ~1 XOR -> 1.0 gate conservative lower bound)
      - Prime F_q: ~ 2 * (log2 q)^2 bit operations
    """
    if q == 2:
        return 1.0
    b = math.log2(q)
    return 2.0 * b * b


# =============================================================================
# Algebraic Attack Cost Models (Classical & Quantum)
# =============================================================================

@dataclass
class AttackEstimate:
    name: str
    log2_gates: float
    params: Dict[str, object]


def estimate_hybrid_f4(n: int, m: int, q: int, omega: float, quantum: bool = False) -> AttackEstimate:
    """
    Bettale-Faugere-Perret Hybrid F4/F5:
      Guess k variables, solve remaining (n - k) variables in m equations at D_reg.
      Classical cost: q^k * N_cols^omega * C_mul
      Quantum (Grover on k guessed variables): q^(k/2) * N_cols^omega * C_mul
    """
    mul_g = math.log2(field_mul_gates(q))
    log2_q = math.log2(q)
    guess_factor = 0.5 if quantum else 1.0

    best_cost = 1e18
    best_params: Dict[str, object] = {}

    max_k = min(n - 1, 48 if q > 2 else n - 1)
    for k in range(0, max_k + 1):
        nv = n - k
        dreg = semi_regular_dreg(nv, m, q)
        l2_cols = log2_monomials(nv, dreg, q)
        # Attacker-favorable: omit the 3x constant and log factors
        cost = guess_factor * k * log2_q + omega * l2_cols + mul_g
        if cost < best_cost:
            best_cost = cost
            best_params = {"k_guess": k, "n_rem": nv, "d_reg": dreg, "omega": omega}

    label = (
        f"Quantum Grover-Hybrid-F4 (omega={omega:.2f})"
        if quantum
        else f"Hybrid-F4/F5 (omega={omega:.2f})"
    )
    return AttackEstimate(label, round(best_cost, 2), best_params)


def estimate_wiedemann_xl(n: int, m: int, q: int, quantum: bool = False) -> AttackEstimate:
    """
    Block-Wiedemann XL on the sparse Macaulay matrix of degree D_reg:
      Row weight W_row = number of monomials in a degree-2 equation in (n-k) vars.
      Field operations: 3 * W_row * N_cols^2 per guess.
    """
    mul_g = math.log2(field_mul_gates(q))
    log2_q = math.log2(q)
    guess_factor = 0.5 if quantum else 1.0

    best_cost = 1e18
    best_params: Dict[str, object] = {}

    max_k = min(n - 1, 48 if q > 2 else n - 1)
    for k in range(0, max_k + 1):
        nv = n - k
        dreg = semi_regular_dreg(nv, m, q)
        l2_cols = log2_monomials(nv, dreg, q)
        if q == 2:
            row_w = nv * (nv - 1) / 2.0 + nv + 1.0
        else:
            row_w = (nv + 1) * (nv + 2) / 2.0
        cost = guess_factor * k * log2_q + math.log2(3.0 * row_w) + 2.0 * l2_cols + mul_g
        if cost < best_cost:
            best_cost = cost
            best_params = {"k_guess": k, "n_rem": nv, "d_reg": dreg}

    label = "Quantum Grover-Wiedemann-XL" if quantum else "Block-Wiedemann XL"
    return AttackEstimate(label, round(best_cost, 2), best_params)


def _crossbred_valid(nv: int, m: int, q: int, D: int, d: int, k_lin: int) -> bool:
    """
    Check Joux-Vitse Crossbred (EUROCRYPT 2018) / Duarte (2020) sufficiency condition:
    After fixing (n - nv) variables, partition remaining nv vars into:
      - k_lin "linearization" variables (kept at degree <= d)
      - (nv - k_lin) "elimination" variables
    We need enough Macaulay degree-D combinations to eliminate all monomials whose
    degree in the first k_lin variables exceeds d, leaving >= 1 non-trivial degree-d
    relation (or >= C(k_lin + d, d) relations to linearize).
    Using the standard Hilbert-series Crossbred bound (MQOM / NIST Round 2 estimator):
      Let H_{nv, m}(t) be the semi-regular Hilbert series in nv vars, m eqs,
      and H_{k_lin, m}(t) in k_lin vars, m eqs.
      Degree-D Macaulay equations yield R(D, d) = [t^D]( (1/(1-t)) * (H_{k_lin,m}(t) - H_{nv,m}(t)) )
      Wait: exact Joux-Vitse sufficiency requires:
        Number of degree-<=D monomials with deg_x <= d minus dim of syzygy space
        <= available rows in the submatrix M_{D,d}.
      We compute the exact submatrix column count C_elim(D, d) (monomials of total
      degree <= D whose degree in the first k_lin vars is > d) and compare against
      available independent degree-D combinations from the semi-regular Hilbert series.
    """
    if d < 1 or d >= D or k_lin < 1 or k_lin >= nv:
        return False

    # Total independent polynomials at degree <= D in (nv, m):
    #   rank(M_D) = Mon(nv, D) - sum_{i=0}^{D} max(0, [t^i] H_{nv,m}(t))
    h_full = hilbert_series_coeffs(nv, m, q, max_d=D)
    dim_quot_full = 0
    for i in range(D + 1):
        if h_full[i] <= 0:
            break
        dim_quot_full += h_full[i]

    # Monomials of total degree <= D in nv variables
    if q == 2:
        total_mon = sum(math.comb(nv, i) for i in range(min(D, nv) + 1))
        # Monomials of degree <= D whose degree in the k_lin sub-variables is <= d
        kept_mon = 0
        rem = nv - k_lin
        for a in range(min(d, k_lin) + 1):
            ca = math.comb(k_lin, a)
            for b in range(min(D - a, rem) + 1):
                kept_mon += ca * math.comb(rem, b)
        # Monomials strictly in the k_lin variables of degree <= d
        sub_mon = sum(math.comb(k_lin, i) for i in range(min(d, k_lin) + 1))
    else:
        total_mon = math.comb(nv + D, D)
        rem = nv - k_lin
        kept_mon = 0
        for a in range(d + 1):
            ca = math.comb(k_lin + a - 1, a) if a > 0 else 1
            kept_mon += ca * math.comb(rem + (D - a), D - a)
        sub_mon = math.comb(k_lin + d, d)

    rank_M_D = total_mon - dim_quot_full
    elim_cols = total_mon - kept_mon
    # To eliminate all `elim_cols` high-degree monomials and still produce enough
    # linearly independent equations (at least k_lin + 1 for d=1, or sub_mon for general d)
    # to linearize the k_lin-variable subsystem:
    needed_eqs = sub_mon if d == 1 else max(k_lin + 1, sub_mon // 2)
    return (rank_M_D - elim_cols) >= needed_eqs


def estimate_crossbred(n: int, m: int, q: int, quantum: bool = False) -> AttackEstimate:
    """
    Joux-Vitse Crossbred (EUROCRYPT 2018) with Block-Wiedemann preprocessing step:
      Outer guess on (n - nv) variables, preprocessing eliminates high-degree columns
      at degree D into a degree-d linearization system on k_lin variables, then
      evaluates the linear system across q^(nv - k_lin) assignments (or q^((nv-k_lin)/2)
      with Grover).
    """
    mul_g = math.log2(field_mul_gates(q))
    log2_q = math.log2(q)
    guess_factor = 0.5 if quantum else 1.0

    best_cost = 1e18
    best_params: Dict[str, object] = {}

    # Search feasible region of (k_outer, k_lin, D, d)
    # Note: for q > 2, optimal Crossbred fixes only a few variables (k_lin near nv),
    # whereas for q == 2, optimal Crossbred fixes many variables (k_lin small).
    d_max = 8 if q == 2 else 14
    max_outer = min(n - 4, 16 if q > 2 else min(n - 10, 180))
    step_outer = 1 if q > 2 else 8

    for k_outer in range(0, max_outer + 1, step_outer):
        nv = n - k_outer
        dreg = semi_regular_dreg(nv, m, q)
        for D in range(2, min(dreg, d_max) + 1):
            for d in range(1, min(D, 3)):
                if q > 2:
                    k_candidates = range(max(2, nv - 16), nv)
                else:
                    k_candidates = range(max(2, d + 1), min(nv, 44), 2)
                for k_lin in k_candidates:
                    if not _crossbred_valid(nv, m, q, D, d, k_lin):
                        continue
                    # Preprocessing step (sparse Wiedemann on degree-D Macaulay matrix)
                    l2_sub = log2_monomials(nv, D, q)
                    row_w = (nv * (nv + 1) / 2.0) + 1.0
                    pre_cost = math.log2(3.0 * row_w) + 2.0 * l2_sub + mul_g

                    # Linearization step repeated over q^(nv - k_lin) inner guesses
                    l2_lin = log2_monomials(k_lin, d, q)
                    inner_guesses = nv - k_lin
                    lin_cost = (
                        guess_factor * (k_outer + inner_guesses) * log2_q
                        + 2.37155 * l2_lin
                        + mul_g
                    )
                    pre_total = guess_factor * k_outer * log2_q + pre_cost
                    total = max(pre_total, lin_cost) + math.log2(
                        1.0 + 2.0 ** (-abs(pre_total - lin_cost))
                    )
                    if total < best_cost:
                        best_cost = total
                        best_params = {
                            "k_outer": k_outer,
                            "k_lin": k_lin,
                            "D": D,
                            "d": d,
                        }
                    break  # Larger k_lin only increases linearization cost

    if best_cost >= 1e17:
        # Crossbred does not beat D_reg within D <= d_max; report fallback to Hybrid-F4
        fb = estimate_hybrid_f4(n, m, q, omega=2.37155, quantum=quantum)
        return AttackEstimate(
            "Quantum Crossbred (falls back to Hybrid-F4)"
            if quantum
            else "Crossbred (falls back to Hybrid-F4)",
            fb.log2_gates,
            fb.params,
        )

    label = "Quantum Grover-Crossbred" if quantum else "Crossbred (Joux-Vitse)"
    return AttackEstimate(label, round(best_cost, 2), best_params)


def estimate_f2_specialized(n: int, m: int) -> List[AttackEstimate]:
    """Specialized Boolean MQ attacks over F_2 (m == n)."""
    # 1. Dinur (EUROCRYPT 2021): O(n^2 * 2^{0.6943 n}) bit operations for n == m
    #    (conservative lower bound without hidden constants: 0.6943*n + 2*log2(n))
    dinur_exact = 0.6943 * n + 2.0 * math.log2(n)
    # 2. BooleanSolve (Bardet-Faugere-Salvy-Spaenlehauer, J. Complexity 2013):
    #    Classical: 2^{0.792 n}; Quantum (Grover on guessed vars): 2^{0.462 n}
    bs_classical = 0.792 * n
    bs_quantum = 0.462 * n
    return [
        AttackEstimate("Dinur Polynomial Method (EUROCRYPT 2021, F_2)", round(dinur_exact, 2), {"exp": "0.6943*n + 2*log2(n)"}),
        AttackEstimate("BooleanSolve Classical (F_2)", round(bs_classical, 2), {"exp": "0.792*n"}),
        AttackEstimate("Quantum Grover-BooleanSolve (F_2)", round(bs_quantum, 2), {"exp": "0.462*n"}),
    ]


# =============================================================================
# VOLEitH Fiat-Shamir Soundness & Size Estimator
# =============================================================================

@dataclass
class PolaronProfile:
    name: str
    nist_level: int
    status: str
    q: int
    n: int
    m: int
    tau: int
    tree_depth: int
    m_leaves: int
    ext_deg: int
    pad_elems: int
    seed_bytes: int
    hash_bytes: int
    sk_bytes: int


def compute_voleith_metrics(p: PolaronProfile) -> Dict[str, object]:
    """
    Compute exact VOLEitH interactive one-shot and 5-pass round-by-round soundness
    (Baum et al. CRYPTO 2023 + Kales-Zaverucha), QROM query lower bound, and exact
    PK / signature byte sizes.
    """
    pair_count = p.tau * (p.tau - 1) // 2
    # Adaptive consistency check collision error across all C(tau, 2) tree pairs: C(tau, 2) / q^PAD
    eps_cons_bits = p.pad_elems * math.log2(p.q) - math.log2(pair_count)
    # Extension-field quadratic random linear combination error: |K|^(-1) = q^(-ext_deg)
    eps_comb_bits = p.ext_deg * math.log2(p.q)
    # Degree-2 VOLEitH polynomial root bound across tau depth-D GGM trees: 2 / M_leaves^tau
    eps_vole_bits = p.tau * math.log2(p.m_leaves) - 1.0

    # Interactive one-shot soundness error: C(tau, 2)/q^PAD + 1/|K| + 2/M^tau
    eps_total = (2.0 ** (-eps_cons_bits)) + (2.0 ** (-eps_comb_bits)) + (2.0 ** (-eps_vole_bits))
    oneshot_soundness_bits = -math.log2(eps_total)

    # 5-pass Round-by-Round (RBR) soundness errors for non-interactive Fiat-Shamir:
    #   Round 1 (Challenge 1): eps_1 = C(tau, 2)/q^PAD + tau/|K|
    #   Round 2 (Challenge 2): eps_2 = 2/M^tau
    eps_rbr1 = (2.0 ** (-eps_cons_bits)) + p.tau * (2.0 ** (-eps_comb_bits))
    rbr1_bits = -math.log2(eps_rbr1)
    rbr2_bits = eps_vole_bits

    # Kales-Zaverucha 2-stage Fiat-Shamir splitting bound (classical hash queries)
    kz_classical_bits = min(rbr1_bits, rbr2_bits)
    # Quantum (QROM) offline hash grinding via Grover: ~ 0.5 * min(rbr1_bits, rbr2_bits)
    qrom_queries_bits = 0.5 * kz_classical_bits

    # Exact byte sizes matching SPEC.md
    if p.q == 2:
        n_bytes = (p.n + 7) // 8
        m_bytes = (p.m + 7) // 8
        ext_bytes = (p.ext_deg + 7) // 8
        pad_bytes = (p.pad_elems + 7) // 8
        vec_bytes = (p.n + p.ext_deg + p.pad_elems + 7) // 8
    else:
        n_bytes = p.n
        m_bytes = p.m
        ext_bytes = p.ext_deg
        pad_bytes = p.pad_elems
        vec_bytes = p.n + p.ext_deg + p.pad_elems

    pk_bytes = p.hash_bytes + m_bytes
    ggm_path_bytes = p.tree_depth * p.seed_bytes
    sig_bytes = (
        p.hash_bytes                          # sig_salt
        + p.hash_bytes                        # h_com
        + p.hash_bytes                        # h_eval
        + n_bytes                             # delta_0
        + (p.tau - 1) * vec_bytes             # delta_align[tau-1]
        + pad_bytes                           # u_tilde
        + ext_bytes                           # A1_tilde
        + p.tau * (ggm_path_bytes + p.hash_bytes)  # (ggm_path || hidden_lc) * tau
    )

    return {
        "pk_bytes": pk_bytes,
        "sig_bytes": sig_bytes,
        "consistency_bits": round(eps_cons_bits, 2),
        "combination_bits": round(eps_comb_bits, 2),
        "vole_degree2_bits": round(eps_vole_bits, 2),
        "oneshot_soundness_bits": round(oneshot_soundness_bits, 2),
        "rbr_round1_bits": round(rbr1_bits, 2),
        "rbr_round2_bits": round(rbr2_bits, 2),
        "kz_classical_bits": round(kz_classical_bits, 2),
        "qrom_grover_queries_bits": round(qrom_queries_bits, 2),
    }


def evaluate_profile(p: PolaronProfile) -> Dict[str, object]:
    classical_attacks: List[AttackEstimate] = [
        estimate_hybrid_f4(p.n, p.m, p.q, omega=2.0, quantum=False),
        estimate_hybrid_f4(p.n, p.m, p.q, omega=2.37155, quantum=False),
        estimate_hybrid_f4(p.n, p.m, p.q, omega=2.807, quantum=False),
        estimate_wiedemann_xl(p.n, p.m, p.q, quantum=False),
        estimate_crossbred(p.n, p.m, p.q, quantum=False),
    ]
    quantum_attacks: List[AttackEstimate] = [
        AttackEstimate("Grover Exhaustive Search (q^{n/2})", round(0.5 * p.n * math.log2(p.q), 2), {"n": p.n}),
        estimate_hybrid_f4(p.n, p.m, p.q, omega=2.0, quantum=True),
        estimate_wiedemann_xl(p.n, p.m, p.q, quantum=True),
    ]
    if p.q == 2:
        f2_est = estimate_f2_specialized(p.n, p.m)
        classical_attacks.extend(f2_est[:2])
        quantum_attacks.append(f2_est[2])

    min_classical = min(a.log2_gates for a in classical_attacks)
    min_quantum = min(a.log2_gates for a in quantum_attacks)
    vole = compute_voleith_metrics(p)

    # NIST Categories (classical gate targets: L1=143, L3=207, L5=272; symmetric key-search bits: 128/192/256)
    nist_gate_target = {1: 143.0, 3: 207.0, 5: 272.0}[p.nist_level]
    nist_sym_bits = {1: 128.0, 3: 192.0, 5: 256.0}[p.nist_level]
    passes_nist = (
        min_classical >= nist_gate_target
        and vole["oneshot_soundness_bits"] >= nist_sym_bits
        and min_quantum >= (0.5 * nist_sym_bits)
    )

    return {
        "profile": asdict(p),
        "voleith": vole,
        "classical_attacks": [asdict(a) for a in classical_attacks],
        "quantum_attacks": [asdict(a) for a in quantum_attacks],
        "summary": {
            "min_classical_mq_gates": round(min_classical, 2),
            "min_quantum_mq_gates": round(min_quantum, 2),
            "oneshot_soundness_bits": vole["oneshot_soundness_bits"],
            "nist_classical_gate_target": nist_gate_target,
            "nist_soundness_target": nist_sym_bits,
            "passes_nist_target": passes_nist,
        },
    }


PROFILES: List[PolaronProfile] = [
    # Normative NIST Category 1 profiles (SPEC.md v0.2)
    PolaronProfile(
        name="Polaron-128f", nist_level=1, status="Normative (SPEC v0.1/v0.2)",
        q=251, n=56, m=56, tau=17, tree_depth=8, m_leaves=250,
        ext_deg=17, pad_elems=18, seed_bytes=16, hash_bytes=32, sk_bytes=32,
    ),
    PolaronProfile(
        name="Polaron-128s", nist_level=1, status="Normative (SPEC v0.2)",
        q=2, n=256, m=256, tau=17, tree_depth=8, m_leaves=256,
        ext_deg=136, pad_elems=144, seed_bytes=16, hash_bytes=32, sk_bytes=32,
    ),
    # Candidate NIST Category 3 (192-bit) profiles
    PolaronProfile(
        name="Polaron-192f (candidate)", nist_level=3, status="Research Candidate (L3)",
        q=251, n=80, m=80, tau=25, tree_depth=8, m_leaves=250,
        ext_deg=25, pad_elems=26, seed_bytes=24, hash_bytes=48, sk_bytes=48,
    ),
    PolaronProfile(
        name="Polaron-192s (candidate)", nist_level=3, status="Research Candidate (L3)",
        q=2, n=320, m=320, tau=25, tree_depth=8, m_leaves=256,
        ext_deg=200, pad_elems=208, seed_bytes=24, hash_bytes=48, sk_bytes=48,
    ),
    # Candidate NIST Category 5 (256-bit) profiles
    PolaronProfile(
        name="Polaron-256f (candidate)", nist_level=5, status="Research Candidate (L5)",
        q=251, n=104, m=104, tau=33, tree_depth=8, m_leaves=250,
        ext_deg=33, pad_elems=34, seed_bytes=32, hash_bytes=64, sk_bytes=64,
    ),
    PolaronProfile(
        name="Polaron-256s (candidate)", nist_level=5, status="Research Candidate (L5)",
        q=2, n=416, m=416, tau=33, tree_depth=8, m_leaves=256,
        ext_deg=264, pad_elems=272, seed_bytes=32, hash_bytes=64, sk_bytes=64,
    ),
]


def print_report(results: List[Dict[str, object]]) -> None:
    print("=" * 94)
    print("POLARON REPRODUCIBLE ALGEBRAIC & VOLEitH SECURITY ESTIMATOR (NIST CATEGORIES 1 / 3 / 5)")
    print("=" * 94)
    header = (
        f"{'Profile':<26} {'L':>1} {'Field':>6} {'n=m':>4} {'PK':>6} {'Sig':>7} "
        f"{'MQ(Cl)':>8} {'MQ(Q)':>8} {'VOLE':>7} {'Status':>7}"
    )
    print(header)
    print("-" * 94)
    for r in results:
        p = r["profile"]
        v = r["voleith"]
        s = r["summary"]
        field_s = f"F_{p['q']}"
        ok = "PASS" if s["passes_nist_target"] else "FAIL"
        print(
            f"{p['name']:<26} {p['nist_level']:>1} {field_s:>6} {p['n']:>4} "
            f"{v['pk_bytes']:>5}B {v['sig_bytes']:>6}B "
            f"{s['min_classical_mq_gates']:>7.1f}b {s['min_quantum_mq_gates']:>7.1f}b "
            f"{v['oneshot_soundness_bits']:>6.1f}b {ok:>7}"
        )

    print("\nDetailed Breakdown for Normative Profiles:")
    for r in results[:2]:
        p = r["profile"]
        v = r["voleith"]
        print(f"\n--- {p['name']} (q={p['q']}, n=m={p['n']}, tau={p['tau']}, PK={v['pk_bytes']} B, Sig={v['sig_bytes']} B) ---")
        print(
            f"  VOLEitH Soundness: {v['oneshot_soundness_bits']:.2f} bits "
            f"(consistency={v['consistency_bits']:.1f}b, comb={v['combination_bits']:.1f}b, "
            f"deg2={v['vole_degree2_bits']:.1f}b, QROM Grover queries={v['qrom_grover_queries_bits']:.1f}b)"
        )
        for a in r["classical_attacks"]:
            print(f"  [Classical] {a['name']:<46} : {a['log2_gates']:>6.2f} log2-gates  {a['params']}")
        for a in r["quantum_attacks"]:
            print(f"  [Quantum]   {a['name']:<46} : {a['log2_gates']:>6.2f} log2-gates  {a['params']}")
    print("=" * 94)


def main() -> None:
    parser = argparse.ArgumentParser(description="Polaron algebraic and VOLEitH security estimator.")
    parser.add_argument("--json", action="store_true", help="Print full structured JSON output")
    parser.add_argument("--verify", action="store_true", help="Assert exact normative sizes and NIST margins")
    args = parser.parse_args()

    results = [evaluate_profile(p) for p in PROFILES]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_report(results)

    if args.verify:
        # Exact normative byte-size checks against SPEC.md
        r_128f = results[0]
        r_128s = results[1]
        assert r_128f["voleith"]["pk_bytes"] == 88, "Polaron-128f PK size mismatch"
        assert r_128f["voleith"]["sig_bytes"] == 4363, "Polaron-128f Sig size mismatch"
        assert r_128s["voleith"]["pk_bytes"] == 64, "Polaron-128s PK size mismatch"
        assert r_128s["voleith"]["sig_bytes"] == 3955, "Polaron-128s Sig size mismatch"
        for r in results:
            assert r["summary"]["passes_nist_target"], f"{r['profile']['name']} failed NIST target!"
        print("\n[VERIFY OK] All normative SPEC sizes and NIST Category 1/3/5 security bounds verified!")


if __name__ == "__main__":
    main()
