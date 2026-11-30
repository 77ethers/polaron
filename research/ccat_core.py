"""
CCAT Core: Crystal-Charge Anisotropic Transport over F_q (q = 251).

Implements the simulated non-periodic high-dimensional Coulomb-polaron crystal:
- Public crystal parameters are expanded deterministically from a 32-byte
  `crystal_seed` using SHAKE256 with unbiased rejection sampling.
- Each crystallographic probe direction k in {0, ..., m-1} has:
    1. On-site polaron distortion vector h^(k) in F_q^N
    2. Upper-triangular Coulomb + Hubbard coupling tensor J^(k) in F_q^(N(N+1)/2)
       (diagonal entries J_{ii} model Hubbard on-site repulsion U_i s_i^2;
        off-diagonal entries J_{ij} model long-range anisotropic Coulomb/strain
        coupling between sites i and j along probe axis d_k).
- Core physical-mathematical map (Directional Conductivity Operator):
    G_k(s) = sum_{i} h^(k)_i * s_i + sum_{i <= j} J^(k)_{ij} * s_i * s_j  (mod q)
- Exact Bilinear Cross-Coulomb Polar Form:
    B(x, y) = G(x + y) - G(x) - G(y)  (mod q)
  which satisfies G(x + y) = G(x) + G(y) + B(x, y) mod q identically.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Sequence, Tuple

# Prime modulus q = 251: largest prime < 256 so every field element fits in 1 byte.
Q = 251


def sample_fq_stream(seed: bytes, domain_sep: bytes, count: int, q: int = Q) -> List[int]:
    """
    Deterministically expand `seed` into `count` uniform elements in F_q using
    SHAKE256 + unbiased rejection sampling (reject bytes >= 251).
    """
    out: List[int] = []
    # Over-request slightly (~2% rejection rate for q=251)
    block_idx = 0
    while len(out) < count:
        needed = count - len(out)
        raw_len = int(needed * 1.08) + 32
        xof = hashlib.shake_256(domain_sep + seed + block_idx.to_bytes(4, "little"))
        raw = xof.digest(raw_len)
        for byte in raw:
            if byte < q:
                out.append(byte)
                if len(out) == count:
                    break
        block_idx += 1
    return out


def vec_add(a: Sequence[int], b: Sequence[int], q: int = Q) -> List[int]:
    return [(x + y) % q for x, y in zip(a, b)]


def vec_sub(a: Sequence[int], b: Sequence[int], q: int = Q) -> List[int]:
    return [(x - y) % q for x, y in zip(a, b)]


def vec_scale(alpha: int, a: Sequence[int], q: int = Q) -> List[int]:
    return [(alpha * x) % q for x in a]


def fq_inv(a: int, q: int = Q) -> int:
    if a % q == 0:
        raise ZeroDivisionError("0 has no inverse in F_q")
    return pow(a % q, q - 2, q)


@dataclass(frozen=True)
class CrystalParams:
    """Parameters defining a simulated CCAT crystal."""

    n_sites: int   # Number of localized charge-trap lattice sites N
    m_dirs: int    # Number of crystallographic probe directions m
    q: int = Q     # Prime field modulus (default 251 = 1 byte per element)

    @property
    def num_pairs(self) -> int:
        """Number of upper-triangular pairs (i <= j): Hubbard + Coulomb terms."""
        return (self.n_sites * (self.n_sites + 1)) // 2


class CrystalEngine:
    """
    Simulated disordered anisotropic Coulomb-polaron crystal over F_q.
    All coupling tensors are derived on the fly from a 32-byte `crystal_seed`.
    """

    def __init__(self, crystal_seed: bytes, params: CrystalParams) -> None:
        if len(crystal_seed) != 32:
            raise ValueError("crystal_seed must be exactly 32 bytes")
        self.crystal_seed = crystal_seed
        self.params = params
        self.n = params.n_sites
        self.m = params.m_dirs
        self.q = params.q
        self.num_pairs = params.num_pairs

        # Expand on-site polaron vectors h^(k) and anisotropic Coulomb-Hubbard tensors J^(k)
        total_h = self.m * self.n
        total_j = self.m * self.num_pairs

        h_flat = sample_fq_stream(crystal_seed, b"CCAT-POLARON-H", total_h, self.q)
        j_flat = sample_fq_stream(crystal_seed, b"CCAT-COULOMB-J", total_j, self.q)

        self.H: List[List[int]] = [
            h_flat[k * self.n : (k + 1) * self.n] for k in range(self.m)
        ]
        self.J: List[List[int]] = [
            j_flat[k * self.num_pairs : (k + 1) * self.num_pairs]
            for k in range(self.m)
        ]

    def _pair_products(self, x: Sequence[int]) -> List[int]:
        """Compute upper-triangular pairwise charge products x_i * x_j mod q."""
        q = self.q
        n = self.n
        pairs: List[int] = []
        append = pairs.append
        for i in range(n):
            xi = x[i]
            for j in range(i, n):
                append((xi * x[j]) % q)
        return pairs

    def _bilinear_pairs(self, x: Sequence[int], y: Sequence[int]) -> List[int]:
        """
        Compute symmetric bilinear charge cross-terms for B(x, y):
          - i == j (Hubbard cross-term): 2 * x_i * y_i mod q
          - i <  j (Coulomb cross-term): (x_i * y_j + x_j * y_i) mod q
        """
        q = self.q
        n = self.n
        pairs: List[int] = []
        append = pairs.append
        for i in range(n):
            xi = x[i]
            yi = y[i]
            append((2 * xi * yi) % q)
            for j in range(i + 1, n):
                append((xi * y[j] + x[j] * yi) % q)
        return pairs

    def conductivity(self, charge_state: Sequence[int]) -> List[int]:
        """
        Evaluate directional electrical conductivity vector G(s) in F_q^m
        for a given electron placement / charge configuration `s` in F_q^N.
        """
        if len(charge_state) != self.n:
            raise ValueError(f"Expected charge vector of length {self.n}")
        q = self.q
        pairs = self._pair_products(charge_state)
        out: List[int] = []
        for k in range(self.m):
            hk = self.H[k]
            jk = self.J[k]
            lin = sum(a * b for a, b in zip(hk, charge_state))
            quad = sum(a * b for a, b in zip(jk, pairs))
            out.append((lin + quad) % q)
        return out

    def polar_interaction(self, x: Sequence[int], y: Sequence[int]) -> List[int]:
        """
        Evaluate exact bilinear cross-Coulomb interaction B(x, y) in F_q^m:
            B(x, y) = G(x + y) - G(x) - G(y)  (mod q)
        """
        if len(x) != self.n or len(y) != self.n:
            raise ValueError(f"Expected charge vectors of length {self.n}")
        q = self.q
        bpairs = self._bilinear_pairs(x, y)
        out: List[int] = []
        for k in range(self.m):
            jk = self.J[k]
            out.append(sum(a * b for a, b in zip(jk, bpairs)) % q)
        return out


def verify_charge_split_identity(crystal: CrystalEngine, x: Sequence[int], y: Sequence[int]) -> bool:
    """Verify G(x + y) == G(x) + G(y) + B(x, y) mod q."""
    xy = vec_add(x, y, crystal.q)
    lhs = crystal.conductivity(xy)
    gx = crystal.conductivity(x)
    gy = crystal.conductivity(y)
    bxy = crystal.polar_interaction(x, y)
    rhs = [(gx[k] + gy[k] + bxy[k]) % crystal.q for k in range(crystal.m)]
    return lhs == rhs
