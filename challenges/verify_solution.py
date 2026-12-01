#!/usr/bin/env python3
"""
Standalone Verifier for Polaron Public Cryptanalysis Challenges.

Accepts ANY canonical witness vector `s` (in hex) satisfying G(s) == v for the
selected challenge ID in `challenges/challenges.json`.

Usage:
  python3 challenges/verify_solution.py POLARON-F2-N14 <witness_hex>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_challenges import (  # noqa: E402
    eval_crystal,
    expand_challenge_crystal,
    pack_vec,
    unpack_vec,
)


def verify_challenge_solution(challenge_id: str, witness_hex: str) -> bool:
    ch_path = Path(__file__).resolve().parent / "challenges.json"
    data = json.loads(ch_path.read_text())
    by_id = {c["id"]: c for c in data["challenges"]}
    if challenge_id not in by_id:
        raise KeyError(f"Unknown challenge ID: {challenge_id}")

    c = by_id[challenge_id]
    q, n, m = c["q"], c["n"], c["m"]
    cseed = bytes.fromhex(c["crystal_seed_hex"])
    target_v = bytes.fromhex(c["target_v_hex"])

    raw_s = bytes.fromhex(witness_hex.strip())
    s = unpack_vec(raw_s, n, q)
    H, J = expand_challenge_crystal(c["track"], n, m, q, cseed)
    got_v = pack_vec(eval_crystal(H, J, s, q), q)

    ok = got_v == target_v
    if ok:
        same_planted = hashlib.sha3_256(raw_s).hexdigest() == c["planted_witness_sha3_256"]
        tag = "planted witness" if same_planted else "alternate preimage!"
        print(f"[VALID] {challenge_id} (q={q}, n={n}, m={m}): G(s) == target_v ({tag})")
    else:
        print(f"[INVALID] {challenge_id}: G(s) != target_v")
    return ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a witness solution for a Polaron challenge.")
    parser.add_argument("challenge_id", help="Challenge ID from challenges/challenges.json")
    parser.add_argument("witness_hex", help="Candidate witness s encoded in hex")
    args = parser.parse_args()

    ok = verify_challenge_solution(args.challenge_id, args.witness_hex)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
