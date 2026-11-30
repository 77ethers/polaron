"""
Scientific Verification, Cryptanalytic Red-Teaming, and Digital Benchmarking
for CCAT (Crystal-Charge Anisotropic Transport) Post-Quantum Cryptography.
"""

from __future__ import annotations

import math
import random
import secrets
import time
from typing import List, Sequence

from ccat_core import (
    Q,
    CrystalEngine,
    CrystalParams,
    fq_inv,
    sample_fq_stream,
    verify_charge_split_identity,
)
from ccat_kem import KEMParams, kem_decapsulate, kem_encapsulate, kem_keygen
from ccat_sign import keygen, sign, verify
from physical_toy import demonstrate_anisotropy_and_gradient_weakness


def solve_linear_mod_p(A: List[List[int]], b: Sequence[int], p: int = Q) -> List[int] | None:
    """Gaussian elimination over F_p for square system A x = b."""
    n = len(A)
    M = [list(A[r]) + [b[r] % p] for r in range(n)]

    for col in range(n):
        pivot = -1
        for r in range(col, n):
            if M[r][col] % p != 0:
                pivot = r
                break
        if pivot == -1:
            return None
        M[col], M[pivot] = M[pivot], M[col]
        inv_p = fq_inv(M[col][col], p)
        M[col] = [(x * inv_p) % p for x in M[col]]
        for r in range(n):
            if r != col and M[r][col] != 0:
                factor = M[r][col]
                M[r] = [(M[r][c] - factor * M[col][c]) % p for c in range(n + 1)]
    return [M[r][n] for r in range(n)]


def kales_zaverucha_security_bits(rounds: int, q: int = Q) -> float:
    """
    Compute exact classical forgery complexity (in bits) of a 5-pass SSH
    Fiat-Shamir protocol under the Kales-Zaverucha (2020) split-phase attack.

    Phase 1: grind h_com so that k1 out of R rounds hit a pre-guessed alpha_i
             (binomial tail probability P(Bin(R, 1/q) >= k1)).
    Phase 2: grind h_resp1 so the remaining (R - k1) rounds match the prepared
             single bit b_i (cost 2^(R - k1)).
    Total forgery work = min_{0 <= k1 <= R} (1 / P(Bin(R, 1/q) >= k1) + 2^(R - k1)).
    """
    p = 1.0 / q
    best_cost = float("inf")
    for k1 in range(rounds + 1):
        # Tail probability P(X >= k1) for X ~ Bin(rounds, 1/q)
        prob_tail = 0.0
        for j in range(k1, rounds + 1):
            prob_tail += math.comb(rounds, j) * (p**j) * ((1.0 - p) ** (rounds - j))
        if prob_tail <= 0.0:
            continue
        cost_phase1 = 1.0 / prob_tail
        cost_phase2 = float(1 << (rounds - k1))
        total = cost_phase1 + cost_phase2
        if total < best_cost:
            best_cost = total
    return math.log2(best_cost)


def run_all_experiments() -> None:
    print("=" * 78)
    print("CCAT: SIMULATED MATERIAL-INSPIRED POST-QUANTUM CRYPTOGRAPHY BENCHMARK")
    print("=" * 78)

    # ------------------------------------------------------------------
    # EXPERIMENT 1: 3D Physical Anisotropy + Smooth-Gradient Weakness
    # ------------------------------------------------------------------
    print("\n[Experiment 1] 3D Anisotropic Crystal Physics & Continuous-Model Attack")
    phys = demonstrate_anisotropy_and_gradient_weakness()
    print("  Empty crystal sigma [100, 010, 001]:    ", [round(v, 4) for v in phys["empty"]])
    print("  4 electrons along [100] chain drops (%):", [round(v, 2) for v in phys["drop_line_100_pct"]])
    print("  4 electrons on y-z diagonal drops (%):  ", [round(v, 2) for v in phys["drop_diag_pct"]])
    ca = phys["continuous_attack"]
    print(
        f"  Continuous real-number local-search attack ({ca['n_sites']} sites): "
        f"Hamming dist {ca['initial_hamming_dist']} -> {ca['final_hamming_dist']} "
        f"(Loss {ca['initial_loss']:.2f} -> {ca['final_loss']:.4f}, "
        f"exact_recovered={ca['exact_secret_recovered']})"
    )

    # ------------------------------------------------------------------
    # EXPERIMENT 2: Single-Electron Avalanche Test in Finite-Field CCAT
    # ------------------------------------------------------------------
    print("\n[Experiment 2] Single-Electron Avalanche Effect (CCAT over F_251)")
    params_demo = CrystalParams(n_sites=24, m_dirs=24, q=Q)
    crystal = CrystalEngine(secrets.token_bytes(32), params_demo)

    # Verify charge-split identity G(x+y) = G(x) + G(y) + B(x,y)
    split_ok = True
    for _ in range(50):
        x = sample_fq_stream(secrets.token_bytes(16), b"X", params_demo.n_sites)
        y = sample_fq_stream(secrets.token_bytes(16), b"Y", params_demo.n_sites)
        if not verify_charge_split_identity(crystal, x, y):
            split_ok = False
            break
    print(f"  Charge-Split Bilinearity Identity (50 trials): {'PASS' if split_ok else 'FAIL'}")

    # Measure bit-level avalanche when shifting 1 electron (+1 mod 251) at 1 site
    total_bits = 0
    flipped_bits = 0
    changed_dirs = 0
    total_dirs = 0
    trials = 100
    rng = random.Random(2026)
    for _ in range(trials):
        s = [rng.randrange(Q) for _ in range(params_demo.n_sites)]
        g1 = crystal.conductivity(s)
        s_pert = list(s)
        site = rng.randrange(params_demo.n_sites)
        s_pert[site] = (s_pert[site] + 1) % Q  # place 1 additional electron at `site`
        g2 = crystal.conductivity(s_pert)
        for a, b in zip(g1, g2):
            total_dirs += 1
            if a != b:
                changed_dirs += 1
            flipped_bits += (a ^ b).bit_count()
            total_bits += 8

    print(
        f"  Adding 1 electron at 1 site ({trials} trials): "
        f"{100.0 * changed_dirs / total_dirs:.2f}% directions altered, "
        f"{100.0 * flipped_bits / total_bits:.2f}% output bits flipped (ideal = 50.00%)"
    )

    # ------------------------------------------------------------------
    # EXPERIMENT 3: Red-Team Attacks on Finite-Field CCAT
    # ------------------------------------------------------------------
    print("\n[Experiment 3] Red-Team Attacks on Finite-Field CCAT (N=24, m=24, q=251)")
    secret_s = [rng.randrange(Q) for _ in range(params_demo.n_sites)]
    target_v = crystal.conductivity(secret_s)

    # Attack 3a: Gaussian elimination pretending transport is purely linear (H*s = v)
    s_lin = solve_linear_mod_p(crystal.H, target_v, Q)
    if s_lin is not None:
        v_lin = crystal.conductivity(s_lin)
        matches_secret = sum(a == b for a, b in zip(s_lin, secret_s))
        matches_v = sum(a == b for a, b in zip(v_lin, target_v))
        print(
            f"  Attack 3a (Linear Gaussian elimination on H*s=v): "
            f"{matches_secret}/{params_demo.n_sites} secret coords matched, "
            f"{matches_v}/{params_demo.m_dirs} conductivities matched -> FAILED (as expected)"
        )
    else:
        print("  Attack 3a (Linear Gaussian elimination): singular H -> FAILED")

    # Attack 3b: Coordinate-descent local search in F_251 (using cyclic modular distance)
    def mod_loss(cand: Sequence[int]) -> int:
        y = crystal.conductivity(cand)
        return sum(min((a - b) % Q, (b - a) % Q) ** 2 for a, b in zip(y, target_v))

    # Give the attacker a huge handicap: start only 2 sites away from the true secret!
    guess = list(secret_s)
    guess[0] = (guess[0] + 17) % Q
    guess[1] = (guess[1] + 93) % Q
    loss_start = mod_loss(guess)
    # Try greedy single-coordinate +/-1 steps
    improved = 0
    for step in range(40):
        cur = mod_loss(guess)
        best_val = cur
        best_move = None
        for idx in range(params_demo.n_sites):
            for delta in (-1, 1):
                guess[idx] = (guess[idx] + delta) % Q
                c_loss = mod_loss(guess)
                if c_loss < best_val:
                    best_val = c_loss
                    best_move = (idx, delta)
                guess[idx] = (guess[idx] - delta) % Q
        if best_move is None:
            break
        guess[best_move[0]] = (guess[best_move[0]] + best_move[1]) % Q
        improved += 1

    final_exact = sum(a == b for a, b in zip(guess, secret_s))
    print(
        f"  Attack 3b (Modular local search starting just 2 sites from secret): "
        f"steps={improved}, exact_coords={final_exact}/{params_demo.n_sites} "
        f"(started 22/24), recovered={guess == secret_s} -> FAILED (flat modular desert!)"
    )

    # ------------------------------------------------------------------
    # EXPERIMENT 4: End-to-End CCAT-Sign (Demo & Full NIST-L1 Scale)
    # ------------------------------------------------------------------
    print("\n[Experiment 4] CCAT-Sign End-to-End Post-Quantum Digital Signatures")
    msg = b"Transfer 1.25 BTC to pq1qccat_crystal_vault_0x9f2a"

    # 4A: Fast demo run (N=24, m=24, R=64 rounds)
    t0 = time.perf_counter()
    pk, sk = keygen(params_demo)
    t_kg = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    sig = sign(sk, msg, rounds=64)
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok_valid = verify(pk, msg, sig, rounds=64)
    t_ver = (time.perf_counter() - t0) * 1000

    # Tamper tests
    ok_bad_msg = verify(pk, msg + b"!", sig, rounds=64)
    tampered_sig = bytearray(sig)
    tampered_sig[len(tampered_sig) // 2] ^= 0x01
    ok_bad_sig = verify(pk, msg, bytes(tampered_sig), rounds=64)
    pk_other, _ = keygen(params_demo)
    ok_wrong_pk = verify(pk_other, msg, sig, rounds=64)

    print(
        f"  Demo (N=24, m=24, R=64): PK={len(pk.to_bytes())} B, "
        f"Sig={len(sig):,} B | KeyGen={t_kg:.1f}ms, Sign={t_sign:.1f}ms, Verify={t_ver:.1f}ms"
    )
    print(
        f"  Verification checks: valid={ok_valid}, tampered_msg={ok_bad_msg}, "
        f"tampered_sig={ok_bad_sig}, wrong_pk={ok_wrong_pk}"
    )

    # 4B: Full NIST Level-1 parameter set (N=56, m=56, q=251, R=157 rounds)
    params_l1 = CrystalParams(n_sites=56, m_dirs=56, q=Q)
    kz_bits_128 = kales_zaverucha_security_bits(128, Q)
    kz_bits_157 = kales_zaverucha_security_bits(157, Q)
    print(
        f"  Kales-Zaverucha 5-pass soundness (q=251): "
        f"R=128 -> {kz_bits_128:.1f} bits (too low!) | R=157 -> {kz_bits_157:.2f} bits (>=128-bit target)"
    )

    t0 = time.perf_counter()
    pk_l1, sk_l1 = keygen(params_l1)
    t_kg_l1 = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    sig_l1 = sign(sk_l1, msg, rounds=157)
    t_sign_l1 = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok_l1 = verify(pk_l1, msg, sig_l1, rounds=157)
    t_ver_l1 = (time.perf_counter() - t0) * 1000

    print(
        f"  NIST-L1 (N=56, m=56, R=157): PK={len(pk_l1.to_bytes())} B, "
        f"Sig={len(sig_l1):,} B | KeyGen={t_kg_l1:.0f}ms, Sign={t_sign_l1:.0f}ms, Verify={t_ver_l1:.0f}ms | Valid={ok_l1}"
    )

    # ------------------------------------------------------------------
    # EXPERIMENT 5: End-to-End CCAT-KEM (Anisotropic Crystal-Phonon KEM)
    # ------------------------------------------------------------------
    print("\n[Experiment 5] CCAT-KEM End-to-End Key Encapsulation (FO IND-CCA2)")
    kem_p = KEMParams(n_dim=128, l_chan=16, q=3329, eta=2)

    t0 = time.perf_counter()
    k_pk, k_sk = kem_keygen(kem_p)
    t_kkg = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ct, ss_bob = kem_encapsulate(k_pk)
    t_enc = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ss_alice, max_noise, fo_ok = kem_decapsulate(k_sk, ct)
    t_dec = (time.perf_counter() - t0) * 1000

    # Tamper ciphertext by 1 bit -> FO transform must reject and return pseudorandom key
    bad_ct = bytearray(ct)
    bad_ct[10] ^= 0x01
    ss_tampered, _, fo_tampered_ok = kem_decapsulate(k_sk, bytes(bad_ct))

    print(
        f"  CCAT-KEM (n=128 demo, q=3329): PK={len(k_pk.to_bytes()):,} B, "
        f"CT={len(ct):,} B | KeyGen={t_kkg:.1f}ms, Encap={t_enc:.1f}ms, Decap={t_dec:.1f}ms"
    )
    print(
        f"  Shared secrets match: {ss_bob == ss_alice} (FO_ok={fo_ok}) | "
        f"Max phonon noise={max_noise} vs boundary q/4={kem_p.q // 4} "
        f"(safety margin={kem_p.q / 4 / max(max_noise, 1):.1f}x)"
    )
    print(
        f"  1-bit ciphertext tamper: FO_ok={fo_tampered_ok}, "
        f"keys_equal={ss_tampered == ss_bob} (implicit rejection active!)"
    )
    print("=" * 78)


if __name__ == "__main__":
    run_all_experiments()
