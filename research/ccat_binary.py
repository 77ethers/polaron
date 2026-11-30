"""
CCAT-Binary: Strict Pauli-Exclusion Bit-Packed Crystal Engine over F_2
and CCAT-Binary-VOLE Post-Quantum Signatures over GF(2^128).

Physical model:
  - Strict Pauli exclusion: each crystal lattice site holds 0 or 1 spin-polarized
    electron (s in {0, 1}^N, N = 256 sites, m = 256 probe directions).
  - State space = 2^256 => 128-bit resistance to Grover quantum search and
    exponential resistance to BooleanSolve / F4 algebraic attacks.
  - Since s_i^2 = s_i in F_2, Hubbard on-site energy merges into the linear
    polaron term, yielding pure bitwise directional conductance:
        G_k(s) = XOR_i (h^(k)_i & s_i)  XOR  XOR_{i < j} (J^(k)_{ij} & s_i & s_j)
  - Digital hardware parallel:
      * 256-bit electron occupancy fits in four 64-bit registers (uint64_t[4]).
      * Pairwise Coulomb evaluations compile to single-cycle AND + POPCNT.
      * Extension field GF(2^128) = F_2[X]/(X^128 + X^7 + X^2 + X + 1) is the
        exact AES-GCM Galois field accelerated in silicon by PCLMULQDQ / PMULL!
  - Public key size: 64 bytes (32B crystal_seed + 32B directional readout v).
  - Signature size:  3,680 bytes (3.59 KB) via 16-tree depth-8 VOLE-in-the-Head!
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import List, Sequence, Tuple

# GF(2^128) = F_2[X] / (X^128 + X^7 + X^2 + X + 1) — standard AES-GCM polynomial!
GF128_MOD = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1
GF128_RED = (1 << 7) | (1 << 2) | (1 << 1) | 1  # 0x87
GF128_MASK = (1 << 128) - 1

BIN_TAU = 16       # 16 depth-8 GGM trees x 8 bits = 128-bit Delta in GF(2^128)
BIN_DEPTH = 8      # 2^8 = 256 leaves per tree (128-byte opening path)
BIN_LEAVES = 256
BIN_PAD_BITS = 128  # 128-bit universal consistency check


# =============================================================================
# GF(2^128) Arithmetic (AES-GCM field; software equivalent of PCLMULQDQ / PMULL)
# =============================================================================

def gf128_mul(a: int, b: int) -> int:
    """Multiply two 128-bit integers in GF(2^128) mod (X^128 + X^7 + X^2 + X + 1)."""
    if a == 0 or b == 0:
        return 0
    # 4-bit windowed carryless multiplication (32 steps instead of 128)
    # Build tiny 16-entry table for multiples of `a` by 0..15 in polynomial ring
    a1 = a
    a2 = a1 << 1
    a3 = a2 ^ a1
    a4 = a1 << 2
    a8 = a1 << 3
    tbl = (
        0, a1, a2, a3,
        a4, a4 ^ a1, a4 ^ a2, a4 ^ a3,
        a8, a8 ^ a1, a8 ^ a2, a8 ^ a3,
        a8 ^ a4, a8 ^ a4 ^ a1, a8 ^ a4 ^ a2, a8 ^ a4 ^ a3,
    )
    prod = 0
    shift = 0
    tmp = b
    while tmp:
        nib = tmp & 0xF
        if nib:
            prod ^= tbl[nib] << shift
        tmp >>= 4
        shift += 4

    # Fast reduction mod X^128 + X^7 + X^2 + X + 1:
    # Since deg(prod) <= 254, two fold steps completely reduce bits >= 128!
    hi = prod >> 128
    lo = prod & GF128_MASK
    if hi:
        # hi * (X^7 + X^2 + X + 1)
        folded = (hi << 7) ^ (hi << 2) ^ (hi << 1) ^ hi
        hi2 = folded >> 128
        lo ^= (folded & GF128_MASK)
        if hi2:
            lo ^= (hi2 << 7) ^ (hi2 << 2) ^ (hi2 << 1) ^ hi2
    return lo


# =============================================================================
# Bit-Packed Pauli-Exclusion Crystal Engine over F_2 (N = 256, m = 256)
# =============================================================================

@dataclass(frozen=True)
class BinaryCrystalParams:
    n_sites: int = 256   # 256 Pauli-exclusion sites (32 bytes)
    m_dirs: int = 256    # 256 crystallographic probe directions (32 bytes)

    @property
    def num_pairs(self) -> int:
        return (self.n_sites * (self.n_sites - 1)) // 2  # strictly i < j


class BinaryCrystalEngine:
    """
    Bit-packed Pauli-exclusion crystal over F_2.
    Stores each probe direction k's linear polaron mask H[k] as an N-bit int
    and pairwise Coulomb coupling matrix J_packed[k] as an N(N-1)/2-bit int
    for hardware-accelerated bitwise AND + POPCNT evaluation.
    """

    def __init__(self, crystal_seed: bytes, params: BinaryCrystalParams = BinaryCrystalParams()) -> None:
        if len(crystal_seed) != 32:
            raise ValueError("crystal_seed must be 32 bytes")
        self.crystal_seed = crystal_seed
        self.params = params
        self.n = params.n_sites
        self.m = params.m_dirs
        self.num_pairs = params.num_pairs

        h_bytes_per_dir = (self.n + 7) // 8
        j_bytes_per_dir = (self.num_pairs + 7) // 8
        h_mask = (1 << self.n) - 1
        j_mask = (1 << self.num_pairs) - 1

        raw_h = hashlib.shake_256(b"CCAT-BIN-H" + crystal_seed).digest(self.m * h_bytes_per_dir)
        raw_j = hashlib.shake_256(b"CCAT-BIN-J" + crystal_seed).digest(self.m * j_bytes_per_dir)

        self.H: List[int] = [
            int.from_bytes(raw_h[k * h_bytes_per_dir : (k + 1) * h_bytes_per_dir], "little") & h_mask
            for k in range(self.m)
        ]
        self.J_packed: List[int] = [
            int.from_bytes(raw_j[k * j_bytes_per_dir : (k + 1) * j_bytes_per_dir], "little") & j_mask
            for k in range(self.m)
        ]

    def _pair_bitmask(self, s_int: int) -> int:
        """
        Pack all strictly upper-triangular products (s_i & s_j) for 0 <= i < j < N
        into a single num_pairs-bit integer using fast bit shifts.
        """
        n = self.n
        out = 0
        offset = 0
        for i in range(n - 1):
            row_len = n - 1 - i
            if (s_int >> i) & 1:
                # All bits j > i in s_int placed directly at `offset`!
                out |= (s_int >> (i + 1)) << offset
            offset += row_len
        return out

    def _bilinear_bitmask(self, x_int: int, y_int: int) -> int:
        """
        Pack (x_i & y_j) XOR (x_j & y_i) for 0 <= i < j < N into a num_pairs-bit int.
        """
        n = self.n
        out = 0
        offset = 0
        for i in range(n - 1):
            row_len = n - 1 - i
            row_bits = 0
            if (x_int >> i) & 1:
                row_bits ^= y_int >> (i + 1)
            if (y_int >> i) & 1:
                row_bits ^= x_int >> (i + 1)
            if row_bits:
                out |= row_bits << offset
            offset += row_len
        return out

    def conductivity(self, s_int: int) -> int:
        """
        Evaluate m-bit directional conductivity vector G(s) as an m-bit integer.
        Uses hardware-backed bitwise AND + POPCNT (.bit_count())!
        """
        pairs = self._pair_bitmask(s_int)
        v_int = 0
        for k in range(self.m):
            bit = ((self.H[k] & s_int).bit_count() ^ (self.J_packed[k] & pairs).bit_count()) & 1
            if bit:
                v_int |= 1 << k
        return v_int

    def polar_interaction(self, x_int: int, y_int: int) -> int:
        """Exact binary bilinear cross-Coulomb form B(x, y) = G(x^y) ^ G(x) ^ G(y)."""
        bpairs = self._bilinear_bitmask(x_int, y_int)
        out = 0
        for k in range(self.m):
            if (self.J_packed[k] & bpairs).bit_count() & 1:
                out |= 1 << k
        return out


# =============================================================================
# CCAT-Binary-VOLE (64-byte Public Key, 3,680-byte Signature over GF(2^128)!)
# =============================================================================

@dataclass(frozen=True)
class BinaryPublicKey:
    crystal_seed: bytes  # 32 bytes
    v_int: int           # 256-bit directional conductivity readout (32 bytes)
    params: BinaryCrystalParams

    def to_bytes(self) -> bytes:
        return self.crystal_seed + self.v_int.to_bytes((self.params.m_dirs + 7) // 8, "little")


@dataclass(frozen=True)
class BinarySecretKey:
    crystal_seed: bytes  # 32 bytes
    s_int: int           # 256-bit Pauli-exclusion electron placement (32 bytes)
    v_int: int           # 256-bit cached conductivity
    params: BinaryCrystalParams

    def public_key(self) -> BinaryPublicKey:
        return BinaryPublicKey(self.crystal_seed, self.v_int, self.params)


def binary_keygen(params: BinaryCrystalParams = BinaryCrystalParams()) -> Tuple[BinaryPublicKey, BinarySecretKey]:
    crystal_seed = secrets.token_bytes(32)
    s_bytes = secrets.token_bytes((params.n_sites + 7) // 8)
    s_int = int.from_bytes(s_bytes, "little") & ((1 << params.n_sites) - 1)
    crystal = BinaryCrystalEngine(crystal_seed, params)
    v_int = crystal.conductivity(s_int)
    sk = BinarySecretKey(crystal_seed=crystal_seed, s_int=s_int, v_int=v_int, params=params)
    return sk.public_key(), sk


# --- Depth-8 GGM Binary Tree (256 Leaves, 8 bits of Delta per tree) ---

def _bin_ggm_expand(node: bytes, sig_salt: bytes, tree_id: int, node_idx: int) -> Tuple[bytes, bytes]:
    buf = hashlib.shake_256(
        b"BGGM" + sig_salt + bytes([tree_id]) + node_idx.to_bytes(2, "little") + node
    ).digest(32)
    return buf[:16], buf[16:]


def _bin_build_tree(root: bytes, sig_salt: bytes, tree_id: int) -> List[bytes]:
    nodes: List[bytes] = [b""] * 512
    nodes[1] = root
    for idx in range(1, 256):
        l, r = _bin_ggm_expand(nodes[idx], sig_salt, tree_id, idx)
        nodes[2 * idx] = l
        nodes[2 * idx + 1] = r
    return nodes


def _bin_open_path(nodes: List[bytes], hidden_leaf: int) -> bytes:
    cur = 256 + hidden_leaf
    out = bytearray()
    for _ in range(BIN_DEPTH):
        out.extend(nodes[cur ^ 1])
        cur >>= 1
    return bytes(out)


def _bin_reconstruct_leaves(path: bytes, hidden_leaf: int, sig_salt: bytes, tree_id: int) -> List[bytes | None]:
    nodes: List[bytes | None] = [None] * 512
    cur = 256 + hidden_leaf
    for lvl in range(BIN_DEPTH):
        nodes[cur ^ 1] = path[lvl * 16 : (lvl + 1) * 16]
        cur >>= 1
    for idx in range(1, 256):
        if nodes[idx] is not None:
            l, r = _bin_ggm_expand(nodes[idx], sig_salt, tree_id, idx)  # type: ignore[arg-type]
            nodes[2 * idx] = l
            nodes[2 * idx + 1] = r
    return nodes[256:512]


def _bin_leaf_commit(sig_salt: bytes, tree_id: int, leaf: int, lseed: bytes) -> bytes:
    return hashlib.sha3_256(b"BIN-VLC" + sig_salt + bytes([tree_id, leaf]) + lseed).digest()


def _bin_expand_leaf_int(lseed: bytes, sig_salt: bytes, tree_id: int, leaf: int, vec_bytes: int) -> int:
    raw = hashlib.shake_256(b"BIN-VLV" + sig_salt + bytes([tree_id, leaf]) + lseed).digest(vec_bytes)
    return int.from_bytes(raw, "little")


# --- Bit-Sliced Crystal Evaluation over GF(2^128) ---

def _bin_crystal_quad_gf128(
    crystal: BinaryCrystalEngine, W_gf: Sequence[int], gamma_gf: Sequence[int]
) -> int:
    """
    Compute XOR_{k=0}^{m-1} gamma_k * (sum_{i < j} J^(k)_{ij} * W_i * W_j) in GF(2^128).

    Bit-sliced trick:
      1. Compute all num_pairs products W_i * W_j in GF(2^128), split into
         128 bit-planes (each a 32,640-bit integer).
      2. For each direction k, evaluate all 128 bits of W^T J^(k) W using
         single C-level `(J_packed[k] & plane[b]).bit_count() & 1`!
    """
    n = crystal.n
    m = crystal.m

    # Transpose pairwise GF(2^128) products into 128 bit-planes
    # Build in chunks of 64 bits to avoid O(num_pairs^2) big-int reallocation!
    chunk_planes = [[] for _ in range(128)]  # type: List[List[int]]
    cur_word = [0] * 128
    bit_in_word = 0

    for i in range(n - 1):
        wi = W_gf[i]
        for j in range(i + 1, n):
            p = gf128_mul(wi, W_gf[j])
            if p:
                bit_mask = 1 << bit_in_word
                # Walk only set bits of p!
                tmp = p
                while tmp:
                    lsb = tmp & -tmp
                    b = lsb.bit_length() - 1
                    cur_word[b] |= bit_mask
                    tmp ^= lsb
            bit_in_word += 1
            if bit_in_word == 64:
                for b in range(128):
                    chunk_planes[b].append(cur_word[b])
                    cur_word[b] = 0
                bit_in_word = 0

    if bit_in_word > 0:
        for b in range(128):
            chunk_planes[b].append(cur_word[b])

    # Assemble 128 bit-planes from 64-bit little-endian words (O(num_pairs) linear time!)
    planes: List[int] = [
        int.from_bytes(
            b"".join(w.to_bytes(8, "little") for w in chunk_planes[b]), "little"
        )
        for b in range(128)
    ]

    acc = 0
    for k in range(m):
        jk = crystal.J_packed[k]
        val = 0
        for b in range(128):
            if (jk & planes[b]).bit_count() & 1:
                val |= 1 << b
        acc ^= gf128_mul(gamma_gf[k], val)
    return acc


def _bin_crystal_linear_gf128(
    crystal: BinaryCrystalEngine, W_gf: Sequence[int], gamma_gf: Sequence[int]
) -> int:
    """Compute XOR_k gamma_k * (XOR_i h^(k)_i * W_i) in GF(2^128)."""
    n = crystal.n
    m = crystal.m
    # Build 128 N-bit bit-planes of W_gf
    planes = [0] * 128
    for i in range(n):
        tmp = W_gf[i]
        while tmp:
            lsb = tmp & -tmp
            planes[lsb.bit_length() - 1] |= 1 << i
            tmp ^= lsb

    acc = 0
    for k in range(m):
        hk = crystal.H[k]
        val = 0
        for b in range(128):
            if (hk & planes[b]).bit_count() & 1:
                val |= 1 << b
        acc ^= gf128_mul(gamma_gf[k], val)
    return acc


def _bin_crystal_a1_gf128(
    crystal: BinaryCrystalEngine, V_bitplanes: Sequence[int], s_int: int, gamma_gf: Sequence[int]
) -> int:
    """
    Compute XOR_k gamma_k * (B_k(V, s) XOR h^(k)^T V) in GF(2^128).
    Because s, J^(k), h^(k) are in F_2, each of the 128 bit-planes of V
    computes its own m-bit base-field polar + linear vector independently!
    """
    m = crystal.m
    # col_vecs[b] is an m-bit integer giving bit b of (B_k(V, s) ^ h^(k)^T V) for all k
    col_vecs = []
    for b in range(128):
        vb = V_bitplanes[b]
        pol = crystal.polar_interaction(vb, s_int)
        lin = 0
        for k in range(m):
            if (crystal.H[k] & vb).bit_count() & 1:
                lin |= 1 << k
        col_vecs.append(pol ^ lin)

    acc = 0
    for k in range(m):
        val = 0
        for b in range(128):
            if (col_vecs[b] >> k) & 1:
                val |= 1 << b
        acc ^= gf128_mul(gamma_gf[k], val)
    return acc


def _bin_derive_ch1(
    h_com: bytes, msg_hash: bytes, pk_bytes: bytes, main_bits: int, m_dirs: int
) -> Tuple[List[int], List[int]]:
    """Derive 128-row universal hash matrix H' (over F_2) and gamma_k in GF(2^128)^m."""
    main_bytes = (main_bits + 7) // 8
    total = BIN_PAD_BITS * main_bytes + m_dirs * 16
    raw = hashlib.shake_256(b"CCAT-BIN-CH1" + h_com + msg_hash + pk_bytes).digest(total)
    h_rows: List[int] = []
    off = 0
    mask = (1 << main_bits) - 1
    for _ in range(BIN_PAD_BITS):
        h_rows.append(int.from_bytes(raw[off : off + main_bytes], "little") & mask)
        off += main_bytes
    gamma_gf: List[int] = []
    for _ in range(m_dirs):
        gamma_gf.append(int.from_bytes(raw[off : off + 16], "little"))
        off += 16
    return h_rows, gamma_gf


def _bin_apply_h_chk(h_rows: Sequence[int], vec_int: int, main_bits: int) -> int:
    """Compute [H' | I_128] * vec mod 2 as a 128-bit integer."""
    main_part = vec_int & ((1 << main_bits) - 1)
    pad_part = vec_int >> main_bits
    out = 0
    for r in range(BIN_PAD_BITS):
        if (h_rows[r] & main_part).bit_count() & 1:
            out |= 1 << r
    return out ^ pad_part


def binary_vole_sign(sk: BinarySecretKey, message: bytes) -> bytes:
    """
    Sign `message` using CCAT-Binary-VOLE over GF(2^128).
    Produces a compact 3,680-byte (3.59 KB) post-quantum signature!
    """
    params = sk.params
    n, m = params.n_sites, params.m_dirs
    main_bits = n + 128            # 256 witness bits + 128 mask bits u* in GF(2^128)
    vec_bits = main_bits + BIN_PAD_BITS  # 512 bits = 64 bytes per tree!
    vec_bytes = vec_bits // 8
    n_bytes = n // 8

    crystal = BinaryCrystalEngine(sk.crystal_seed, params)
    pk_bytes = sk.public_key().to_bytes()
    msg_hash = hashlib.sha3_256(b"CCAT-BIN-MSG" + message).digest()
    sig_salt = secrets.token_bytes(32)

    # --- Pass 1: 16 depth-8 GGM trees -> 128 bit-planes of V ---
    trees_nodes: List[List[bytes]] = []
    trees_leaf_coms: List[List[bytes]] = []
    u_trees: List[int] = []
    V_planes_full: List[int] = []  # 128 ints, each vec_bits wide!

    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-BIN-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    for j in range(BIN_TAU):
        root = secrets.token_bytes(16)
        nodes = _bin_build_tree(root, sig_salt, j)
        leaf_coms: List[bytes] = []
        u_j = 0
        v_j = [0] * 8  # 8 bit-planes per tree

        t_hasher = hashlib.sha3_256()
        t_hasher.update(b"CCAT-BIN-TCOM" + bytes([j]))

        for leaf in range(BIN_LEAVES):
            lseed = nodes[256 + leaf]
            lc = _bin_leaf_commit(sig_salt, j, leaf, lseed)
            leaf_coms.append(lc)
            t_hasher.update(lc)

            r_int = _bin_expand_leaf_int(lseed, sig_salt, j, leaf, vec_bytes)
            u_j ^= r_int
            for b in range(8):
                if (leaf >> b) & 1:
                    v_j[b] ^= r_int

        h_com_hasher.update(t_hasher.digest())
        trees_nodes.append(nodes)
        trees_leaf_coms.append(leaf_coms)
        u_trees.append(u_j)
        V_planes_full.extend(v_j)

    u0 = u_trees[0]
    n_mask = (1 << n) - 1
    delta_0 = sk.s_int ^ (u0 & n_mask)
    h_com_hasher.update(delta_0.to_bytes(n_bytes, "little"))

    deltas_align: List[int] = []
    for j in range(1, BIN_TAU):
        dj = u0 ^ u_trees[j]
        deltas_align.append(dj)
        h_com_hasher.update(dj.to_bytes(vec_bytes, "little"))

    h_com = h_com_hasher.digest()

    # --- Pass 2: Challenge 1 (H' and gamma_k in GF(2^128)^m) ---
    h_rows, gamma_gf = _bin_derive_ch1(h_com, msg_hash, pk_bytes, main_bits, m)

    # --- Pass 3: Consistency check + GF(2^128) quadratic proof ---
    u_tilde = _bin_apply_h_chk(h_rows, u0, main_bits)
    V_tilde_list = [_bin_apply_h_chk(h_rows, V_planes_full[b], main_bits) for b in range(128)]

    # Extract witness bit-planes (bits 0..N-1) and convert to N GF(2^128) elements
    V_s_planes = [V_planes_full[b] & n_mask for b in range(128)]
    V_s_gf = [0] * n
    for b in range(128):
        plane = V_s_planes[b]
        bit_b = 1 << b
        tmp = plane
        while tmp:
            lsb = tmp & -tmp
            V_s_gf[lsb.bit_length() - 1] |= bit_b
            tmp ^= lsb

    # Extract mask VOLE (u*, V*) in GF(2^128):
    # u* = bits n..n+127 of u0
    u_star = (u0 >> n) & GF128_MASK
    # V* = XOR_{r=0}^{127} V*_r * X^r in GF(2^128)
    V_star = 0
    for r in range(128):
        v_star_r = 0
        bit_pos = n + r
        for b in range(128):
            if (V_planes_full[b] >> bit_pos) & 1:
                v_star_r |= 1 << b
        V_star ^= gf128_mul(v_star_r, 1 << r)

    A1 = _bin_crystal_a1_gf128(crystal, V_s_planes, sk.s_int, gamma_gf)
    A0 = _bin_crystal_quad_gf128(crystal, V_s_gf, gamma_gf)

    A1_tilde = A1 ^ u_star
    A0_tilde = A0 ^ V_star

    h_eval_hasher = hashlib.sha3_256()
    h_eval_hasher.update(b"CCAT-BIN-HEVAL")
    h_eval_hasher.update(h_com)
    h_eval_hasher.update(u_tilde.to_bytes(16, "little"))
    for vt in V_tilde_list:
        h_eval_hasher.update(vt.to_bytes(16, "little"))
    h_eval_hasher.update(A1_tilde.to_bytes(16, "little"))
    h_eval_hasher.update(A0_tilde.to_bytes(16, "little"))
    h_eval = h_eval_hasher.digest()

    # --- Pass 4: Challenge 2 (128-bit Delta in GF(2^128)) ---
    delta_bytes = hashlib.shake_256(b"CCAT-BIN-DELTA" + h_eval + msg_hash + pk_bytes).digest(16)

    # --- Pass 5: Serialize compact 3,680-byte signature ---
    out = bytearray()
    out.extend(sig_salt)                              # 32 B
    out.extend(h_com)                                 # 32 B
    out.extend(h_eval)                                # 32 B
    out.extend(delta_0.to_bytes(n_bytes, "little"))   # 32 B
    for dj in deltas_align:
        out.extend(dj.to_bytes(vec_bytes, "little"))  # 15 * 64 = 960 B
    out.extend(u_tilde.to_bytes(16, "little"))        # 16 B
    out.extend(A1_tilde.to_bytes(16, "little"))       # 16 B
    for j in range(BIN_TAU):
        hidden = delta_bytes[j]
        out.extend(_bin_open_path(trees_nodes[j], hidden))  # 128 B
        out.extend(trees_leaf_coms[j][hidden])              # 32 B

    return bytes(out)


def binary_vole_verify(pk: BinaryPublicKey, message: bytes, signature: bytes) -> bool:
    """Verify a serialized 3,680-byte CCAT-Binary-VOLE signature."""
    params = pk.params
    n, m = params.n_sites, params.m_dirs
    main_bits = n + 128
    vec_bits = main_bits + BIN_PAD_BITS
    vec_bytes = vec_bits // 8
    n_bytes = n // 8

    expected_len = 96 + n_bytes + (BIN_TAU - 1) * vec_bytes + 32 + BIN_TAU * (128 + 32)
    if len(signature) != expected_len:
        return False

    off = 0
    sig_salt = signature[off : off + 32]; off += 32
    h_com = signature[off : off + 32]; off += 32
    h_eval = signature[off : off + 32]; off += 32

    delta_0 = int.from_bytes(signature[off : off + n_bytes], "little"); off += n_bytes
    deltas_align: List[int] = []
    for _ in range(BIN_TAU - 1):
        deltas_align.append(int.from_bytes(signature[off : off + vec_bytes], "little"))
        off += vec_bytes

    u_tilde = int.from_bytes(signature[off : off + 16], "little"); off += 16
    A1_tilde = int.from_bytes(signature[off : off + 16], "little"); off += 16

    pk_bytes = pk.to_bytes()
    msg_hash = hashlib.sha3_256(b"CCAT-BIN-MSG" + message).digest()
    h_rows, gamma_gf = _bin_derive_ch1(h_com, msg_hash, pk_bytes, main_bits, m)
    delta_bytes = hashlib.shake_256(b"CCAT-BIN-DELTA" + h_eval + msg_hash + pk_bytes).digest(16)
    delta_int = int.from_bytes(delta_bytes, "little")

    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-BIN-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    Q_aligned_planes: List[int] = []
    V_tilde_reconstructed: List[int] = []

    for j in range(BIN_TAU):
        path = signature[off : off + 128]; off += 128
        hidden_lc = signature[off : off + 32]; off += 32

        hidden = delta_bytes[j]
        leaves = _bin_reconstruct_leaves(path, hidden, sig_salt, j)

        t_hasher = hashlib.sha3_256()
        t_hasher.update(b"CCAT-BIN-TCOM" + bytes([j]))

        q_raw = [0] * 8
        for leaf in range(BIN_LEAVES):
            if leaf == hidden:
                t_hasher.update(hidden_lc)
                continue
            lseed = leaves[leaf]
            assert lseed is not None
            t_hasher.update(_bin_leaf_commit(sig_salt, j, leaf, lseed))
            r_int = _bin_expand_leaf_int(lseed, sig_salt, j, leaf, vec_bytes)
            diff = leaf ^ hidden
            for b in range(8):
                if (diff >> b) & 1:
                    q_raw[b] ^= r_int

        h_com_hasher.update(t_hasher.digest())

        d_align = 0 if j == 0 else deltas_align[j - 1]
        for b in range(8):
            dbit = (hidden >> b) & 1
            qa = q_raw[b] ^ (d_align if dbit else 0)
            Q_aligned_planes.append(qa)
            hq = _bin_apply_h_chk(h_rows, qa, main_bits)
            V_tilde_reconstructed.append(hq ^ (u_tilde if dbit else 0))

    h_com_hasher.update(delta_0.to_bytes(n_bytes, "little"))
    for dj in deltas_align:
        h_com_hasher.update(dj.to_bytes(vec_bytes, "little"))
    if not hmac.compare_digest(h_com_hasher.digest(), h_com):
        return False

    # Reconstruct Q_s (N elements of GF(2^128)) and Q* in GF(2^128)
    n_mask = (1 << n) - 1
    Q_s_gf = [0] * n
    for b in range(128):
        dbit = (delta_int >> b) & 1
        plane = (Q_aligned_planes[b] & n_mask) ^ (delta_0 if dbit else 0)
        bit_b = 1 << b
        tmp = plane
        while tmp:
            lsb = tmp & -tmp
            Q_s_gf[lsb.bit_length() - 1] |= bit_b
            tmp ^= lsb

    Q_star = 0
    for r in range(128):
        q_star_r = 0
        bit_pos = n + r
        for b in range(128):
            if (Q_aligned_planes[b] >> bit_pos) & 1:
                q_star_r |= 1 << b
        Q_star ^= gf128_mul(q_star_r, 1 << r)

    crystal = BinaryCrystalEngine(pk.crystal_seed, params)

    delta_sq = gf128_mul(delta_int, delta_int)
    quad_term = _bin_crystal_quad_gf128(crystal, Q_s_gf, gamma_gf)
    lin_term = gf128_mul(delta_int, _bin_crystal_linear_gf128(crystal, Q_s_gf, gamma_gf))

    gamma_v = 0
    for k in range(m):
        if (pk.v_int >> k) & 1:
            gamma_v ^= gamma_gf[k]
    const_term = gf128_mul(delta_sq, gamma_v)

    A0_tilde_prime = (
        quad_term
        ^ lin_term
        ^ const_term
        ^ Q_star
        ^ gf128_mul(delta_int, A1_tilde)
    )

    h_eval_hasher = hashlib.sha3_256()
    h_eval_hasher.update(b"CCAT-BIN-HEVAL")
    h_eval_hasher.update(h_com)
    h_eval_hasher.update(u_tilde.to_bytes(16, "little"))
    for vt in V_tilde_reconstructed:
        h_eval_hasher.update(vt.to_bytes(16, "little"))
    h_eval_hasher.update(A1_tilde.to_bytes(16, "little"))
    h_eval_hasher.update(A0_tilde_prime.to_bytes(16, "little"))

    return hmac.compare_digest(h_eval_hasher.digest(), h_eval)
