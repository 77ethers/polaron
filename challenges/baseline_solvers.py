#!/usr/bin/env python3
"""
Reference Baseline Cryptanalysis Solvers for Tier-0 Polaron Warm-Up Challenges.

Demonstrates two genuine MQ cryptanalysis techniques on Tier-0 challenges:
  1. Exhaustive / Gray-code search over F_2 (breaking POLARON-F2-N8 and POLARON-F2-N14)
  2. Exact Macaulay-matrix XL + hybrid guessing over F_251 (breaking POLARON-F251-N3)

All recovered witnesses are independently verified through `verify_solution.py`
without ever touching any planted seed.

Usage:
  python3 challenges/baseline_solvers.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate_challenges import (  # noqa: E402
    eval_crystal,
    expand_challenge_crystal,
    pack_vec,
    unpack_vec,
)
from verify_solution import verify_challenge_solution  # noqa: E402


def solve_f2_bruteforce(
    H: List[List[int]], J: List[List[int]], target_v: List[int]
) -> Optional[List[int]]:
    """Bit-packed exhaustive search over F_2^n (exact baseline solver for Tier-0)."""
    m = len(H)
    n = len(H[0])
    target_mask = 0
    for k, bit in enumerate(target_v):
        if bit:
            target_mask |= 1 << k

    # Pack H columns and J pair columns into m-bit integers for fast XOR evaluation
    h_col = [0] * n
    for i in range(n):
        col = 0
        for k in range(m):
            if H[k][i]:
                col |= 1 << k
        h_col[i] = col

    j_col = [[0] * n for _ in range(n)]
    idx = 0
    for i in range(n):
        for j in range(i + 1, n):
            col = 0
            for k in range(m):
                if J[k][idx]:
                    col |= 1 << k
            j_col[i][j] = col
            idx += 1

    # Gray-code enumeration: flipping bit b updates state incrementally in O(n) XORs!
    state = 0
    val = 0
    if val == target_mask:
        return [0] * n
    prev_gray = 0
    for step in range(1, 1 << n):
        gray = step ^ (step >> 1)
        diff = gray ^ prev_gray
        b = diff.bit_length() - 1
        # Toggle bit b in state: update linear h_col[b] and active pairs (i, b) / (b, j)
        val ^= h_col[b]
        for i in range(b):
            if (prev_gray >> i) & 1:
                val ^= j_col[i][b]
        for j in range(b + 1, n):
            if (prev_gray >> j) & 1:
                val ^= j_col[b][j]
        prev_gray = gray
        if val == target_mask:
            return [(gray >> i) & 1 for i in range(n)]
    return None


def _fp_rref_solve(mat: List[List[int]], q: int) -> Optional[List[int]]:
    """Exact Gauss-Jordan RREF over F_q solving A x = b (last col is b)."""
    rows = [r[:] for r in mat]
    nrows = len(rows)
    ncols = len(rows[0]) - 1
    piv_cols: List[int] = []
    r = 0
    for c in range(ncols):
        piv = -1
        for i in range(r, nrows):
            if rows[i][c] % q != 0:
                piv = i
                break
        if piv == -1:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        inv = pow(rows[r][c] % q, q - 2, q)
        pr = rows[r]
        for j in range(c, ncols + 1):
            pr[j] = (pr[j] * inv) % q
        for i in range(nrows):
            if i != r and rows[i][c] != 0:
                f = rows[i][c]
                ri = rows[i]
                for j in range(c, ncols + 1):
                    ri[j] = (ri[j] - f * pr[j]) % q
        piv_cols.append(c)
        r += 1
        if r == nrows:
            break

    # Check consistency
    for i in range(r, nrows):
        if rows[i][ncols] % q != 0:
            return None
    if len(piv_cols) != ncols:
        return None
    return [rows[i][ncols] % q for i in range(ncols)]


def solve_f251_hybrid_xl_n3(
    H: List[List[int]], J: List[List[int]], target_v: List[int], q: int = 251
) -> Optional[List[int]]:
    """
    Hybrid XL solver over F_251 for n = m = 3:
      Guesses x_2 in F_251 (251 guesses), leaving 3 quadratic equations in 2 variables
      (x_0, x_1), which has degree of regularity D_reg = 2 (Wait: 5 non-constant
      monomials [x_0^2, x_0 x_1, x_1^2, x_0, x_1]; multiplying by {1, x_0, x_1} gives
      9 equations in 9 degree-<=3 non-constant monomials -> exact XL linearization!).
    """
    # Exact degree-3 Macaulay monomials in (x_0, x_1) excluding constant 1:
    # deg 3: (0,0,0), (0,0,1), (0,1,1), (1,1,1)
    # deg 2: (0,0), (0,1), (1,1)
    # deg 1: (0,), (1,)
    mons = [
        (0, 0, 0), (0, 0, 1), (0, 1, 1), (1, 1, 1),
        (0, 0), (0, 1), (1, 1),
        (0,), (1,),
    ]
    mon_idx = {m: i for i, m in enumerate(mons)}
    pairs_n3 = [(i, j) for i in range(3) for j in range(i, 3)]
    mults = [(), (0,), (1,)]

    for x2 in range(q):
        # Substitute x_2 into each of the 3 equations -> quadratic eqs in (x_0, x_1)
        sub_eqs: List[Tuple[Dict[Tuple[int, ...], int], int]] = []
        for k in range(3):
            terms: Dict[Tuple[int, ...], int] = {}
            rhs = target_v[k]
            # Linear terms
            terms[(0,)] = H[k][0]
            terms[(1,)] = H[k][1]
            rhs = (rhs - H[k][2] * x2) % q
            # Quadratic terms
            for idx, (i, j) in enumerate(pairs_n3):
                c = J[k][idx]
                if i == 2 and j == 2:
                    rhs = (rhs - c * x2 * x2) % q
                elif j == 2:
                    terms[(i,)] = (terms.get((i,), 0) + c * x2) % q
                else:
                    terms[(i, j)] = (terms.get((i, j), 0) + c) % q
            sub_eqs.append((terms, rhs))

        # Build 9x10 degree-3 Macaulay matrix in (x_0, x_1)
        mat: List[List[int]] = []
        for terms, rhs in sub_eqs:
            for mu in mults:
                row = [0] * (len(mons) + 1)
                for mon, coeff in terms.items():
                    prod = tuple(sorted(mu + mon))
                    row[mon_idx[prod]] = (row[mon_idx[prod]] + coeff) % q
                if mu == ():
                    row[-1] = rhs % q
                else:
                    # rhs * mu moves to LHS with minus sign
                    row[mon_idx[mu]] = (row[mon_idx[mu]] - rhs) % q
                mat.append(row)

        sol = _fp_rref_solve(mat, q)
        if sol is not None:
            x0 = sol[mon_idx[(0,)]]
            x1 = sol[mon_idx[(1,)]]
            cand = [x0, x1, x2]
            if eval_crystal(H, J, cand, q) == target_v:
                return cand
    return None


def main() -> None:
    ch_path = Path(__file__).resolve().parent / "challenges.json"
    by_id = {c["id"]: c for c in json.loads(ch_path.read_text())["challenges"]}

    print("=" * 78)
    print("POLARON TIER-0 REFERENCE CRYPTANALYSIS SOLVERS (BLIND RECOVERY + VERIFICATION)")
    print("=" * 78)

    # 1. Solve POLARON-F2-N8 and POLARON-F2-N14 via Gray-code exhaustive search
    for cid in ("POLARON-F2-N8", "POLARON-F2-N14"):
        c = by_id[cid]
        cseed = bytes.fromhex(c["crystal_seed_hex"])
        target_v = unpack_vec(bytes.fromhex(c["target_v_hex"]), c["m"], c["q"])
        H, J = expand_challenge_crystal(c["track"], c["n"], c["m"], c["q"], cseed)

        t0 = time.perf_counter()
        sol = solve_f2_bruteforce(H, J, target_v)
        dt = (time.perf_counter() - t0) * 1000.0
        assert sol is not None, f"Failed to solve {cid}"
        w_hex = pack_vec(sol, c["q"]).hex()
        print(f"  Solved {cid:<16} via Gray-code F_2 search in {dt:6.2f} ms | witness={w_hex}")
        assert verify_challenge_solution(cid, w_hex)

    # 2. Solve POLARON-F251-N3 via Hybrid Degree-3 Macaulay XL over F_251
    cid = "POLARON-F251-N3"
    c = by_id[cid]
    cseed = bytes.fromhex(c["crystal_seed_hex"])
    target_v = unpack_vec(bytes.fromhex(c["target_v_hex"]), c["m"], c["q"])
    H, J = expand_challenge_crystal(c["track"], c["n"], c["m"], c["q"], cseed)

    t0 = time.perf_counter()
    sol = solve_f251_hybrid_xl_n3(H, J, target_v, q=251)
    dt = (time.perf_counter() - t0) * 1000.0
    assert sol is not None, f"Failed to solve {cid}"
    w_hex = pack_vec(sol, c["q"]).hex()
    print(f"  Solved {cid:<16} via Hybrid Deg-3 XL (F_251) in {dt:6.2f} ms | witness={w_hex}")
    assert verify_challenge_solution(cid, w_hex)

    print("=" * 78)
    print("ALL TIER-0 BASELINE CRYPTANALYSIS SOLVERS SUCCEEDED & VERIFIED!")
    print("=" * 78)


if __name__ == "__main__":
    main()
