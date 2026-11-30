#!/usr/bin/env python3
"""
Deterministic Scaled-Down Polaron Cryptanalysis Challenge Generator.

Generates reproducible scaled-down MQ instances across three tracks:
  - Track A (F251-unstructured)   : Scaled Polaron-128f crystals (SPEC.md §3.3 SHAKE256)
  - Track B (F2-pauli-unstructured): Scaled Polaron-128s crystals (SPEC.md §4.3 AES-CTR / SHAKE256)
  - Track C (Quasicrystal-lifted) : Nonlinearly lifted Fibonacci cut-and-project tensors

Each challenge includes exact estimated classical/quantum bit complexity from
`research/security_estimator.py`.

Usage:
  python3 challenges/generate_challenges.py          # write challenges/challenges.json
  python3 challenges/generate_challenges.py --check  # verify challenges.json matches exactly
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "research"))
sys.path.insert(0, str(REPO_ROOT / "reference_py"))

from quasicrystal import generate_coupling_tensor as qc_generate_tensor  # noqa: E402
from security_estimator import (  # noqa: E402
    estimate_f2_specialized,
    estimate_hybrid_f4,
    estimate_wiedemann_xl,
)


def sample_fq_shake(domain: bytes, seed: bytes, count: int, q: int) -> List[int]:
    """Normative SPEC.md §3.2 continuous SHAKE256 rejection sampler (bound = q)."""
    if q == 2:
        raw = hashlib.shake_256(domain + seed).digest((count + 7) // 8)
        return [(raw[i >> 3] >> (i & 7)) & 1 for i in range(count)]
    # Single continuous SHAKE256 stream matching Polaron-128f SPEC §3.2
    need_bytes = int(count * 1.15) + 64
    while True:
        stream = hashlib.shake_256(domain + seed).digest(need_bytes)
        out = [b for b in stream if b < q]
        if len(out) >= count:
            return out[:count]
        need_bytes *= 2


def expand_challenge_crystal(
    track: str, n: int, m: int, q: int, crystal_seed: bytes
) -> Tuple[List[List[int]], List[List[int]]]:
    """Expand (H, J) deterministically from crystal_seed for any challenge track."""
    if track == "Quasicrystal-lifted":
        return qc_generate_tensor("quasicrystal_lifted", n, m, q, crystal_seed)

    if q == 251:
        num_pairs = n * (n + 1) // 2
        h_flat = sample_fq_shake(b"POLARON128F-V1-H", crystal_seed, m * n, 251)
        j_flat = sample_fq_shake(b"POLARON128F-V1-J", crystal_seed, m * num_pairs, 251)
        H = [h_flat[k * n : (k + 1) * n] for k in range(m)]
        J = [j_flat[k * num_pairs : (k + 1) * num_pairs] for k in range(m)]
        return H, J

    if q == 2:
        num_pairs = n * (n - 1) // 2
        h_flat = sample_fq_shake(b"POLARON-CHAL-F2-H", crystal_seed, m * n, 2)
        j_flat = sample_fq_shake(b"POLARON-CHAL-F2-J", crystal_seed, m * num_pairs, 2)
        H = [h_flat[k * n : (k + 1) * n] for k in range(m)]
        J = [j_flat[k * num_pairs : (k + 1) * num_pairs] for k in range(m)]
        return H, J

    raise ValueError(f"Unsupported q={q}")


def eval_crystal(
    H: List[List[int]], J: List[List[int]], s: List[int], q: int
) -> List[int]:
    """Evaluate directional conductivity v = G(s) over F_q."""
    n = len(s)
    m = len(H)
    if q == 2:
        pairs = [s[i] & s[j] for i in range(n) for j in range(i + 1, n)]
        out = []
        for k in range(m):
            acc = 0
            hk = H[k]
            jk = J[k]
            for i in range(n):
                acc ^= hk[i] & s[i]
            for idx, p in enumerate(pairs):
                acc ^= jk[idx] & p
            out.append(acc)
        return out

    pairs = [(s[i] * s[j]) % q for i in range(n) for j in range(i, n)]
    out = []
    for k in range(m):
        acc = 0
        hk = H[k]
        jk = J[k]
        for i in range(n):
            acc += hk[i] * s[i]
        for idx, p in enumerate(pairs):
            acc += jk[idx] * p
        out.append(acc % q)
    return out


def pack_vec(vec: List[int], q: int) -> bytes:
    if q == 2:
        out = bytearray((len(vec) + 7) // 8)
        for i, bit in enumerate(vec):
            if bit & 1:
                out[i >> 3] |= 1 << (i & 7)
        return bytes(out)
    return bytes(vec)


def unpack_vec(raw: bytes, length: int, q: int) -> List[int]:
    if q == 2:
        if len(raw) != (length + 7) // 8:
            raise ValueError(f"Expected {(length + 7) // 8} packed bytes, got {len(raw)}")
        return [(raw[i >> 3] >> (i & 7)) & 1 for i in range(length)]
    if len(raw) != length:
        raise ValueError(f"Expected {length} F_{q} bytes, got {len(raw)}")
    if any(b >= q for b in raw):
        raise ValueError(f"Non-canonical field element >= {q}")
    return list(raw)


def estimate_hardness(n: int, m: int, q: int) -> Dict[str, float]:
    if n <= 6:
        bf = n * (1.0 if q == 2 else 7.97154355)
        return {"classical_log2_gates": round(bf, 1), "quantum_log2_gates": round(0.5 * bf, 1)}
    cands = [
        estimate_hybrid_f4(n, m, q, omega=2.0, quantum=False).log2_gates,
        estimate_wiedemann_xl(n, m, q, quantum=False).log2_gates,
    ]
    qcands = [
        estimate_hybrid_f4(n, m, q, omega=2.0, quantum=True).log2_gates,
    ]
    if q == 2:
        f2s = estimate_f2_specialized(n, m)
        cands.extend([f2s[0].log2_gates, f2s[1].log2_gates])
        qcands.append(f2s[2].log2_gates)
    return {
        "classical_log2_gates": round(min(cands), 1),
        "quantum_log2_gates": round(min(qcands), 1),
    }


CHALLENGE_SPECS = [
    # Track A: Polaron-128f scaled F_251 unstructured crystals
    ("POLARON-F251-N3",  "F251-unstructured",     251,  3,  3, "Tier-0 (Warm-Up)"),
    ("POLARON-F251-N4",  "F251-unstructured",     251,  4,  4, "Tier-0 (Warm-Up)"),
    ("POLARON-F251-N8",  "F251-unstructured",     251,  8,  8, "Tier-1 (Laptop)"),
    ("POLARON-F251-N12", "F251-unstructured",     251, 12, 12, "Tier-1 (Laptop)"),
    ("POLARON-F251-N16", "F251-unstructured",     251, 16, 16, "Tier-2 (Cluster)"),
    ("POLARON-F251-N24", "F251-unstructured",     251, 24, 24, "Tier-2 (Cluster)"),
    ("POLARON-F251-N32", "F251-unstructured",     251, 32, 32, "Tier-3 (Frontier)"),
    # Track B: Polaron-128s scaled F_2 Pauli unstructured crystals
    ("POLARON-F2-N8",    "F2-pauli-unstructured",   2,  8,  8, "Tier-0 (Warm-Up)"),
    ("POLARON-F2-N14",   "F2-pauli-unstructured",   2, 14, 14, "Tier-0 (Warm-Up)"),
    ("POLARON-F2-N24",   "F2-pauli-unstructured",   2, 24, 24, "Tier-1 (Laptop)"),
    ("POLARON-F2-N36",   "F2-pauli-unstructured",   2, 36, 36, "Tier-1 (Laptop)"),
    ("POLARON-F2-N48",   "F2-pauli-unstructured",   2, 48, 48, "Tier-2 (Cluster)"),
    ("POLARON-F2-N64",   "F2-pauli-unstructured",   2, 64, 64, "Tier-2 (Cluster)"),
    ("POLARON-F2-N80",   "F2-pauli-unstructured",   2, 80, 80, "Tier-3 (Frontier)"),
    # Track C: Aperiodic Nonlinearly Lifted Quasicrystal Research Challenges
    ("POLARON-QC-F251-N8",  "Quasicrystal-lifted", 251,  8,  8, "Tier-1 (Quasicrystal)"),
    ("POLARON-QC-F251-N16", "Quasicrystal-lifted", 251, 16, 16, "Tier-2 (Quasicrystal)"),
    ("POLARON-QC-F2-N24",   "Quasicrystal-lifted",   2, 24, 24, "Tier-1 (Quasicrystal)"),
    ("POLARON-QC-F2-N48",   "Quasicrystal-lifted",   2, 48, 48, "Tier-2 (Quasicrystal)"),
    ("POLARON-QC-F2-N64",   "Quasicrystal-lifted",   2, 64, 64, "Tier-3 (Quasicrystal)"),
]


def build_challenges() -> Dict[str, object]:
    entries = []
    for cid, track, q, n, m, tier in CHALLENGE_SPECS:
        cseed = hashlib.sha3_256(b"POLARON-CHALLENGE-V1-CSEED:" + cid.encode()).digest()
        wseed = hashlib.sha3_256(b"POLARON-CHALLENGE-V1-WITNESS:" + cid.encode()).digest()
        s = sample_fq_shake(b"POLARON-CHALLENGE-V1-S", wseed, n, q)
        H, J = expand_challenge_crystal(track, n, m, q, cseed)
        v = eval_crystal(H, J, s, q)

        s_packed = pack_vec(s, q)
        v_packed = pack_vec(v, q)
        hardness = estimate_hardness(n, m, q)

        entries.append(
            {
                "id": cid,
                "track": track,
                "tier": tier,
                "q": q,
                "n": n,
                "m": m,
                "crystal_seed_hex": cseed.hex(),
                "target_v_hex": v_packed.hex(),
                "planted_witness_sha3_256": hashlib.sha3_256(s_packed).hexdigest(),
                "estimated_classical_log2_gates": hardness["classical_log2_gates"],
                "estimated_quantum_log2_gates": hardness["quantum_log2_gates"],
            }
        )

    return {
        "schema": "polaron-challenges-v1",
        "note": (
            "Reproducible benchmark challenge instances for academic cryptanalysis. "
            "Any witness s satisfying G(s) == v is accepted as a valid solution by verify_solution.py."
        ),
        "challenges": entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or verify Polaron cryptanalysis challenges.")
    parser.add_argument("--check", action="store_true", help="Verify challenges.json matches deterministic output")
    args = parser.parse_args()

    out_path = Path(__file__).resolve().parent / "challenges.json"
    rendered = json.dumps(build_challenges(), indent=2) + "\n"

    if args.check:
        if not out_path.exists():
            raise SystemExit(f"Missing {out_path}")
        if out_path.read_text() != rendered:
            raise SystemExit("challenges.json is out of date! Re-run generate_challenges.py")
        print(f"[PASS] {out_path.name} matches deterministic generator ({len(CHALLENGE_SPECS)} challenges).")
        return

    out_path.write_text(rendered)
    print(f"Generated {len(CHALLENGE_SPECS)} challenges -> {out_path}")


if __name__ == "__main__":
    main()
