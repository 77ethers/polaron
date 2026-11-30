"""
Head-to-Head Benchmark & Adversarial Forgery Verification Suite for:
  1. CCAT-Sign v1      (F_251, 2-cloud 5-pass SSH, R=157)
  2. CCAT-VOLE v2      (F_251, 17-tree VOLE-in-the-Head over F_{251^17})
  3. CCAT-Binary-VOLE  (F_2 Pauli-exclusion, 16-tree VOLEitH over GF(2^128))

Runs active cheating-prover attacks (1-site wrong secret, tree inconsistency,
non-canonical field malleability, GGM path tampering) and prints exact byte
breakdowns and performance comparisons.
"""

from __future__ import annotations

import secrets
import time

from ccat_binary import (
    BinaryCrystalEngine,
    BinaryCrystalParams,
    BinarySecretKey,
    binary_keygen,
    binary_vole_sign,
    binary_vole_verify,
)
from ccat_core import Q, CrystalEngine, CrystalParams
from ccat_sign import CCATSecretKey, keygen, sign, verify
from ccat_vole_sign import vole_sign, vole_verify


def run_v2_suite() -> None:
    print("=" * 82)
    print("CCAT v2 UPGRADE: VOLE-IN-THE-HEAD (F_251^17) & PAULI BINARY (F_2 / GF(2^128))")
    print("=" * 82)

    msg = b"Transfer 1.25 BTC to pq1qccat_v2_vole_crystal_vault_2026"

    # ------------------------------------------------------------------
    # 1. Generate ONE shared NIST-L1 F_251 keypair for v1 vs v2 comparison
    # ------------------------------------------------------------------
    params_f251 = CrystalParams(n_sites=56, m_dirs=56, q=Q)
    t0 = time.perf_counter()
    pk_251, sk_251 = keygen(params_f251)
    t_kg_251 = (time.perf_counter() - t0) * 1000

    # CCAT-Sign v1 (2-cloud 5-pass SSH, R=157 for >=128-bit Kales-Zaverucha)
    t0 = time.perf_counter()
    sig_v1 = sign(sk_251, msg, rounds=157)
    t_sign_v1 = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok_v1 = verify(pk_251, msg, sig_v1, rounds=157)
    t_ver_v1 = (time.perf_counter() - t0) * 1000

    # CCAT-VOLE v2 (17-tree VOLEitH over F_{251^17}, >133.9-bit exact soundness)
    t0 = time.perf_counter()
    sig_vole = vole_sign(sk_251, msg)
    t_sign_vole = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok_vole = vole_verify(pk_251, msg, sig_vole)
    t_ver_vole = (time.perf_counter() - t0) * 1000

    # ------------------------------------------------------------------
    # 2. CCAT-Binary-VOLE (Strict Pauli Exclusion F_2, N=256, m=256, GF(2^128))
    # ------------------------------------------------------------------
    params_bin = BinaryCrystalParams(n_sites=256, m_dirs=256)
    t0 = time.perf_counter()
    pk_bin, sk_bin = binary_keygen(params_bin)
    t_kg_bin = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    sig_bin = binary_vole_sign(sk_bin, msg)
    t_sign_bin = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok_bin = binary_vole_verify(pk_bin, msg, sig_bin)
    t_ver_bin = (time.perf_counter() - t0) * 1000

    # Binary Pauli crystal raw throughput & single-electron avalanche
    bin_engine = BinaryCrystalEngine(pk_bin.crystal_seed, params_bin)
    flips = 0
    trials = 200
    t0 = time.perf_counter()
    for _ in range(trials):
        s_rand = secrets.randbits(256)
        g1 = bin_engine.conductivity(s_rand)
        g2 = bin_engine.conductivity(s_rand ^ (1 << secrets.randbelow(256)))
        flips += (g1 ^ g2).bit_count()
    t_bin_eval = (time.perf_counter() - t0) * 1000 / (2 * trials)

    # Compare against F_251 crystal raw single evaluation speed
    f251_engine = CrystalEngine(pk_251.crystal_seed, params_f251)
    t0 = time.perf_counter()
    for _ in range(100):
        f251_engine.conductivity(sk_251.s)
    t_251_eval = (time.perf_counter() - t0) * 1000 / 100

    # ------------------------------------------------------------------
    # 3. Adversarial Forgery & Tamper Tests
    # ------------------------------------------------------------------
    print("\n[Adversarial Forgery & Tamper Resistance Tests]")

    # Attack A: Cheating prover differs from true electron placement by JUST 1 SITE!
    fake_s_251 = list(sk_251.s)
    fake_s_251[0] = (fake_s_251[0] + 1) % Q
    sk_251_fake = CCATSecretKey(sk_251.crystal_seed, fake_s_251, sk_251.v, sk_251.params)
    forged_vole_1site = vole_sign(sk_251_fake, msg)
    ok_forge_251 = vole_verify(pk_251, msg, forged_vole_1site)

    sk_bin_fake = BinarySecretKey(sk_bin.crystal_seed, sk_bin.s_int ^ 1, sk_bin.v_int, sk_bin.params)
    forged_bin_1site = binary_vole_sign(sk_bin_fake, msg)
    ok_forge_bin = binary_vole_verify(pk_bin, msg, forged_bin_1site)

    # Attack B: Corrupt tree-alignment delta_1 (inconsistent trees across VOLE)
    bad_align_251 = bytearray(sig_vole)
    bad_align_251[96 + 56 + 10] = (bad_align_251[96 + 56 + 10] + 1) % Q
    ok_bad_align_251 = vole_verify(pk_251, msg, bytes(bad_align_251))

    bad_align_bin = bytearray(sig_bin)
    bad_align_bin[96 + 32 + 10] ^= 0x01
    ok_bad_align_bin = binary_vole_verify(pk_bin, msg, bytes(bad_align_bin))

    # Attack C: Non-canonical byte (>= 251) malleability in CCAT-VOLE
    bad_canon_251 = bytearray(sig_vole)
    bad_canon_251[96] = 254  # >= 251 in delta_0
    ok_bad_canon_251 = vole_verify(pk_251, msg, bytes(bad_canon_251))

    # Attack D: 1-bit flip inside GGM seed tree opening path & message tamper
    bad_ggm_251 = bytearray(sig_vole)
    bad_ggm_251[-50] ^= 0x01
    ok_bad_ggm_251 = vole_verify(pk_251, msg, bytes(bad_ggm_251))

    bad_ggm_bin = bytearray(sig_bin)
    bad_ggm_bin[-50] ^= 0x01
    ok_bad_ggm_bin = binary_vole_verify(pk_bin, msg, bytes(bad_ggm_bin))

    ok_bad_msg_251 = vole_verify(pk_251, msg + b"?", sig_vole)
    ok_bad_msg_bin = binary_vole_verify(pk_bin, msg + b"?", sig_bin)

    print(f"  CCAT-VOLE (F_251^17):     valid={ok_vole} | 1-site_forge={ok_forge_251} | "
          f"bad_align={ok_bad_align_251} | non_canon={ok_bad_canon_251} | "
          f"ggm_flip={ok_bad_ggm_251} | msg_flip={ok_bad_msg_251}")
    print(f"  CCAT-Binary (GF(2^128)):  valid={ok_bin} | 1-site_forge={ok_forge_bin} | "
          f"bad_align={ok_bad_align_bin} | ggm_flip={ok_bad_ggm_bin} | "
          f"msg_flip={ok_bad_msg_bin}")

    assert ok_v1 and ok_vole and ok_bin
    assert not any([
        ok_forge_251, ok_forge_bin, ok_bad_align_251, ok_bad_align_bin,
        ok_bad_canon_251, ok_bad_ggm_251, ok_bad_ggm_bin,
        ok_bad_msg_251, ok_bad_msg_bin,
    ])

    # ------------------------------------------------------------------
    # 4. Head-to-Head Summary Table
    # ------------------------------------------------------------------
    print("\n[Crystal Engine Forward Speed & Avalanche]")
    print(f"  F_251 crystal (N=56, m=56):          {t_251_eval:.2f} ms / eval (pure Python)")
    print(f"  F_2 Pauli bit-packed (N=256, m=256): {t_bin_eval:.2f} ms / eval | "
          f"1-electron avalanche = {100.0 * flips / (trials * 256):.2f}% (ideal 50.00%)")

    print("\n[Head-to-Head NIST Level-1 Signature Comparison]")
    print(f"  {'Scheme':<26} {'PK (B)':>8} {'Sig (B)':>10} {'Sign (ms)':>11} {'Verify (ms)':>12} {'Soundness'}")
    print("  " + "-" * 78)
    print(f"  {'CCAT-Sign v1 (2-cloud)':<26} {len(pk_251.to_bytes()):>8} {len(sig_v1):>10,} "
          f"{t_sign_v1:>11.1f} {t_ver_v1:>12.1f} {'128.6b (KZ)'}")
    print(f"  {'CCAT-VOLE v2 (F_251^17)':<26} {len(pk_251.to_bytes()):>8} {len(sig_vole):>10,} "
          f"{t_sign_vole:>11.1f} {t_ver_vole:>12.1f} {'133.9b (1-shot)'}")
    print(f"  {'CCAT-Binary-VOLE (F_2)':<26} {len(pk_bin.to_bytes()):>8} {len(sig_bin):>10,} "
          f"{t_sign_bin:>11.1f} {t_ver_bin:>12.1f} {'127.0b (AES-GF)'}")
    print("  " + "-" * 78)
    print(f"  Size reduction v1 -> CCAT-VOLE (F_251):   {len(sig_v1) / len(sig_vole):.2f}x smaller "
          f"({len(sig_v1):,} B -> {len(sig_vole):,} B)")
    print(f"  Size reduction v1 -> CCAT-Binary (F_2):   {len(sig_v1) / len(sig_bin):.2f}x smaller "
          f"({len(sig_v1):,} B -> {len(sig_bin):,} B)")
    print(f"  Comparison vs SLH-DSA (7,856 B):          CCAT-Binary is {7856 / len(sig_bin):.2f}x smaller!")
    print("=" * 82)


if __name__ == "__main__":
    run_v2_suite()
