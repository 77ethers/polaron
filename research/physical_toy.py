"""
Physical 3D Anisotropic Crystal Simulator & Continuous-vs-Discrete Attack Test.

Models a 3D layered anisotropic crystal (analogous to black phosphorus or a
strained perovskite oxide) where placing localized electrons at lattice sites
alters directional electrical conductance along [100], [010], and [001] via
anisotropic Coulomb-polaron channel blocking.

Also empirically demonstrates WHY raw continuous real-number 3D physics is
cryptographically weak (smooth gradients allow local search to recover electron
positions), motivating our lift to high-dimensional non-periodic finite-field
couplings in CCAT.
"""

from __future__ import annotations

import math
import random
from typing import List, Sequence, Tuple


class AnisotropicCrystal3D:
    """Simulated 3D layered anisotropic crystal with localized charge traps."""

    def __init__(
        self,
        shape: Tuple[int, int, int] = (4, 4, 4),
        anisotropy: Tuple[float, float, float] = (1.0, 0.35, 0.08),
        seed: int = 42,
    ) -> None:
        self.nx, self.ny, self.nz = shape
        self.num_sites = self.nx * self.ny * self.nz
        self.anisotropy = anisotropy
        rng = random.Random(seed)

        # Site coordinates in 3D crystal cell
        self.coords: List[Tuple[int, int, int]] = [
            (x, y, z)
            for x in range(self.nx)
            for y in range(self.ny)
            for z in range(self.nz)
        ]

        # Quenched crystal disorder (random impurity potential per site)
        self.disorder = [rng.uniform(0.8, 1.2) for _ in range(self.num_sites)]

        # Precompute anisotropic directional weights for each site and pair
        # Along axis a in {0: [100], 1: [010], 2: [001]}, a trapped electron
        # pinches conduction preferentially along channels aligned with that axis.
        self.axis_names = ("[100] (x-axis)", "[010] (y-axis)", "[001] (z-axis)")

    def directional_conductance(self, occupancy: Sequence[int]) -> Tuple[float, float, float]:
        """
        Compute normalized directional conductance (sigma_x, sigma_y, sigma_z)
        for a binary electron placement vector `occupancy` in {0, 1}^N.

        Physical model:
        - Each axis consists of parallel 1D atomic transport filaments running
          along that axis (e.g., for [100], filaments are indexed by (y, z)).
        - Placing an electron on a filament creates a local Coulomb-polaron
          barrier (exponential scattering penalty along that filament).
        - Pairwise anisotropic Coulomb repulsion between nearby trapped electrons
          modifies the barrier nonlinearly depending on the displacement vector
          projected onto the probe axis.
        """
        assert len(occupancy) == self.num_sites
        occupied_idx = [i for i, occ in enumerate(occupancy) if occ]

        results: List[float] = []
        for axis in range(3):
            base_sigma = self.anisotropy[axis]
            # Group sites into filaments running along `axis`
            filament_blocks = {}
            for idx in occupied_idx:
                c = self.coords[idx]
                # Filament key = the two coordinates perpendicular to `axis`
                key = tuple(c[a] for a in range(3) if a != axis)
                # Direct on-site polaron scattering strength
                filament_blocks[key] = filament_blocks.get(key, 0.0) + self.disorder[idx]

            # Add pairwise anisotropic Coulomb/strain interaction along `axis`
            for p_idx in range(len(occupied_idx)):
                i = occupied_idx[p_idx]
                ci = self.coords[i]
                key_i = tuple(ci[a] for a in range(3) if a != axis)
                for q_idx in range(p_idx + 1, len(occupied_idx)):
                    j = occupied_idx[q_idx]
                    cj = self.coords[j]
                    dx = ci[0] - cj[0]
                    dy = ci[1] - cj[1]
                    dz = ci[2] - cj[2]
                    dist_sq = dx * dx + dy * dy + dz * dz
                    proj = abs(ci[axis] - cj[axis])
                    # Anisotropic dipole-like screening: stronger when aligned with probe axis
                    coupling = (0.45 * (proj * proj) / dist_sq) / math.sqrt(dist_sq)
                    filament_blocks[key_i] = filament_blocks.get(key_i, 0.0) + coupling

            # Total number of parallel filaments perpendicular to `axis`
            dims = [self.nx, self.ny, self.nz]
            total_filaments = 1
            for a in range(3):
                if a != axis:
                    total_filaments *= dims[a]

            # Each unobstructed filament contributes 1; blocked filaments decay exponentially
            unblocked_count = total_filaments - len(filament_blocks)
            conductance_sum = float(unblocked_count)
            for barrier in filament_blocks.values():
                conductance_sum += math.exp(-1.15 * barrier)

            results.append(base_sigma * (conductance_sum / total_filaments))

        return (results[0], results[1], results[2])


def demonstrate_anisotropy_and_gradient_weakness() -> dict:
    """
    1. Show how electron placement along different crystal planes selectively
       modulates [100], [010], and [001] conductivity.
    2. Run a simple hill-climbing attack on a continuous multi-probe crystal
       to show why smooth real-number physics leaks gradients!
    """
    crystal = AnisotropicCrystal3D(shape=(4, 4, 4), anisotropy=(1.0, 0.5, 0.2), seed=7)

    empty = [0] * crystal.num_sites
    g_empty = crystal.directional_conductance(empty)

    # Place 4 electrons forming a sheet perpendicular to [100] (at x=1, spread across y,z)
    # -> blocks 4 distinct [100] filaments while sharing a single (x=1, z=*) or (x=1, y=*) plane!
    plane_yz = [0] * crystal.num_sites
    for idx, (x, y, z) in enumerate(crystal.coords):
        if x == 1 and y == z:  # diagonal across y-z plane: hits 4 distinct [100], [010], [001] filaments
            plane_yz[idx] = 1
    g_diag = crystal.directional_conductance(plane_yz)

    # Place 4 electrons in a line along [100] (y=0, z=0, x=0..3):
    # -> blocks ONLY 1 filament along [100], but blocks 4 separate filaments along [010] and [001]!
    line_x = [0] * crystal.num_sites
    for idx, (x, y, z) in enumerate(crystal.coords):
        if y == 0 and z == 0:
            line_x[idx] = 1
    g_line_x = crystal.directional_conductance(line_x)

    # Now test a continuous multi-probe crystal (32 continuous directional probes)
    # to show WHY real-number smoothness is dangerous for cryptography:
    rng = random.Random(123)
    n_sites = 32
    m_probes = 32
    # Smooth real-valued anisotropic coupling matrices
    H = [[rng.uniform(-1.0, 1.0) for _ in range(n_sites)] for _ in range(m_probes)]
    J = [
        [
            [rng.uniform(-0.2, 0.2) if j > i else 0.0 for j in range(n_sites)]
            for i in range(n_sites)
        ]
        for _ in range(m_probes)
    ]

    def eval_real(s: Sequence[int]) -> List[float]:
        out = []
        for k in range(m_probes):
            val = sum(H[k][i] * s[i] for i in range(n_sites))
            for i in range(n_sites):
                if s[i]:
                    for j in range(i + 1, n_sites):
                        if s[j]:
                            val += J[k][i][j]
            out.append(val)
        return out

    secret = [rng.randint(0, 1) for _ in range(n_sites)]
    target = eval_real(secret)

    # Greedy single-bit-flip local search (exploiting smooth Euclidean loss)
    guess = [0] * n_sites

    def loss(vec: Sequence[int]) -> float:
        y = eval_real(vec)
        return sum((y[k] - target[k]) ** 2 for k in range(m_probes))

    initial_loss = loss(guess)
    initial_hamming = sum(a != b for a, b in zip(guess, secret))

    for _ in range(60):
        cur_loss = loss(guess)
        best_bit = -1
        best_loss = cur_loss
        for bit in range(n_sites):
            guess[bit] ^= 1
            cand_loss = loss(guess)
            if cand_loss < best_loss:
                best_loss = cand_loss
                best_bit = bit
            guess[bit] ^= 1
        if best_bit == -1:
            break
        guess[best_bit] ^= 1

    final_loss = loss(guess)
    final_hamming = sum(a != b for a, b in zip(guess, secret))

    return {
        "empty": g_empty,
        "line_along_100": g_line_x,
        "diag_yz_plane": g_diag,
        "drop_line_100_pct": tuple(
            100.0 * (1.0 - g_line_x[a] / g_empty[a]) for a in range(3)
        ),
        "drop_diag_pct": tuple(
            100.0 * (1.0 - g_diag[a] / g_empty[a]) for a in range(3)
        ),
        "continuous_attack": {
            "n_sites": n_sites,
            "initial_loss": initial_loss,
            "final_loss": final_loss,
            "initial_hamming_dist": initial_hamming,
            "final_hamming_dist": final_hamming,
            "exact_secret_recovered": final_hamming == 0,
        },
    }


if __name__ == "__main__":
    res = demonstrate_anisotropy_and_gradient_weakness()
    print("Empty crystal conductance [100, 010, 001]:", [round(v, 4) for v in res["empty"]])
    print("4 electrons in [100] chain drops (%):     ", [round(v, 2) for v in res["drop_line_100_pct"]])
    print("4 electrons in diagonal plane drops (%):  ", [round(v, 2) for v in res["drop_diag_pct"]])
    print("Continuous-field local-search attack:     ", res["continuous_attack"])
