"""
Polaron-128s Reference Implementation (Python 3.12, Zero External Dependencies).

Implements the exact byte-level specification in SPEC.md Section 4 (v0.2):
  - Scheme:        Polaron-128s (Pauli-Exclusion F_2 Crystal + AES-128 VOLEitH)
  - Base field:    F_2 (strict Pauli exclusion: s_i in {0, 1}, s_i^2 = s_i)
  - Extension:     K = F_2[X] / (X^136 + X^5 + X^3 + X^2 + 1), |K| = 2^136
  - Crystal:       N = 256 sites, M = 256 axes (axis-packed streaming AES-CTR)
  - GGM / Leaf:    Fixed-key AES-128 Matyas-Meyer-Oseas (MMO) tweakable PRG
  - Keys & Sig:    SK = 32 B (seed), PK = 64 B, Signature = 3,955 B (fixed)
  - Soundness:     134.4 bits one-shot algebraic soundness (no KZ split attack)

NOTE: This readable reference uses Python lookup tables for fast KAT generation.
For constant-time / hardware-accelerated production code, use the C99 core
`libpolaron` (`c/src/polaron128s.c`, AES-NI + PCLMULQDQ + AVX2).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from typing import List, Sequence, Tuple

N_SITES = 256
M_DIRS = 256
N_BYTES = N_SITES // 8                    # 32
M_BYTES = M_DIRS // 8                     # 32
NUM_PAIRS = (N_SITES * (N_SITES - 1)) // 2  # 32,640

TAU = 17
TREE_DEPTH = 8
M_LEAVES = 256
EXT_BITS = 136
EXT_BYTES = 17
PAD_BITS = 144
PAD_BYTES = 18
MAIN_BITS = N_SITES + EXT_BITS            # 392
MAIN_BYTES = MAIN_BITS // 8               # 49
VEC_BITS = MAIN_BITS + PAD_BITS           # 536
VEC_BYTES = VEC_BITS // 8                 # 67

SK_BYTES = 32
PK_BYTES = 32 + M_BYTES                   # 64
SIG_BYTES = (
    32 + 32 + 32
    + N_BYTES
    + (TAU - 1) * VEC_BYTES
    + PAD_BYTES + EXT_BYTES
    + TAU * (TREE_DEPTH * 16 + 32)
)  # 3,955

GF136_MASK = (1 << 136) - 1


# =============================================================================
# Pure-Python FIPS-197 AES-128 (T-table reference for fast KAT generation)
# =============================================================================

def _gf256_xtime(x: int) -> int:
    return ((x << 1) ^ (0x1B if (x & 0x80) else 0)) & 0xFF


def _gf256_mul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _gf256_xtime(a)
        b >>= 1
    return r


def _build_aes_tables() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    sbox = [0] * 256
    for x in range(256):
        inv = 0
        if x != 0:
            for y in range(1, 256):
                if _gf256_mul(x, y) == 1:
                    inv = y
                    break
        s = inv
        for sh in (1, 2, 3, 4):
            s ^= ((inv << sh) | (inv >> (8 - sh))) & 0xFF
        sbox[x] = s ^ 0x63

    t0, t1, t2, t3 = [], [], [], []
    for x in range(256):
        s = sbox[x]
        s2 = _gf256_xtime(s)
        s3 = s2 ^ s
        t0.append((s2 << 24) | (s << 16) | (s << 8) | s3)
        t1.append((s3 << 24) | (s2 << 16) | (s << 8) | s)
        t2.append((s << 24) | (s3 << 16) | (s2 << 8) | s)
        t3.append((s << 24) | (s << 16) | (s3 << 8) | s2)
    return tuple(sbox), tuple(t0), tuple(t1), tuple(t2), tuple(t3)


_AES_SBOX, _AES_T0, _AES_T1, _AES_T2, _AES_T3 = _build_aes_tables()
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_PACK4BE = struct.Struct(">4I")


class AES128:
    """Reference FIPS-197 AES-128 block cipher (encryption + CTR PRG)."""

    __slots__ = ("rk",)

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes")
        sbox = _AES_SBOX
        w = list(_PACK4BE.unpack(key))
        for i in range(4, 44):
            temp = w[i - 1]
            if i % 4 == 0:
                temp = (
                    (sbox[(temp >> 16) & 0xFF] << 24)
                    | (sbox[(temp >> 8) & 0xFF] << 16)
                    | (sbox[temp & 0xFF] << 8)
                    | sbox[(temp >> 24) & 0xFF]
                ) ^ (_AES_RCON[i // 4 - 1] << 24)
            w.append(w[i - 4] ^ temp)
        self.rk = tuple(w)

    def encrypt_block(self, block: bytes) -> bytes:
        rk = self.rk
        t0, t1, t2, t3, sbox = _AES_T0, _AES_T1, _AES_T2, _AES_T3, _AES_SBOX
        s0, s1, s2, s3 = _PACK4BE.unpack(block)
        s0 ^= rk[0]
        s1 ^= rk[1]
        s2 ^= rk[2]
        s3 ^= rk[3]
        for r in range(1, 10):
            o = r * 4
            n0 = t0[s0 >> 24] ^ t1[(s1 >> 16) & 0xFF] ^ t2[(s2 >> 8) & 0xFF] ^ t3[s3 & 0xFF] ^ rk[o]
            n1 = t0[s1 >> 24] ^ t1[(s2 >> 16) & 0xFF] ^ t2[(s3 >> 8) & 0xFF] ^ t3[s0 & 0xFF] ^ rk[o + 1]
            n2 = t0[s2 >> 24] ^ t1[(s3 >> 16) & 0xFF] ^ t2[(s0 >> 8) & 0xFF] ^ t3[s1 & 0xFF] ^ rk[o + 2]
            n3 = t0[s3 >> 24] ^ t1[(s0 >> 16) & 0xFF] ^ t2[(s1 >> 8) & 0xFF] ^ t3[s2 & 0xFF] ^ rk[o + 3]
            s0, s1, s2, s3 = n0, n1, n2, n3
        c0 = ((sbox[s0 >> 24] << 24) | (sbox[(s1 >> 16) & 0xFF] << 16) | (sbox[(s2 >> 8) & 0xFF] << 8) | sbox[s3 & 0xFF]) ^ rk[40]
        c1 = ((sbox[s1 >> 24] << 24) | (sbox[(s2 >> 16) & 0xFF] << 16) | (sbox[(s3 >> 8) & 0xFF] << 8) | sbox[s0 & 0xFF]) ^ rk[41]
        c2 = ((sbox[s2 >> 24] << 24) | (sbox[(s3 >> 16) & 0xFF] << 16) | (sbox[(s0 >> 8) & 0xFF] << 8) | sbox[s1 & 0xFF]) ^ rk[42]
        c3 = ((sbox[s3 >> 24] << 24) | (sbox[(s0 >> 16) & 0xFF] << 16) | (sbox[(s1 >> 8) & 0xFF] << 8) | sbox[s2 & 0xFF]) ^ rk[43]
        return _PACK4BE.pack(c0, c1, c2, c3)

    def ctr_prg(self, out_len: int, ctr_start: int = 0) -> bytes:
        """AES-128-CTR PRG with 32-bit little-endian counter in iv[0..3], iv[4..15]=0."""
        nblocks = (out_len + 15) // 16
        out = bytearray(nblocks * 16)
        pack_ctr = struct.Struct("<I12x").pack
        enc = self.encrypt_block
        for i in range(nblocks):
            out[i * 16 : (i + 1) * 16] = enc(pack_ctr((ctr_start + i) & 0xFFFFFFFF))
        return bytes(out[:out_len])

    def mmo(self, seed: bytes, dom: int, tid: int, idx: int) -> bytes:
        """Fixed-key Matyas-Meyer-Oseas: AES_K(x) ^ x where x = seed ^ (dom||tid||u16le(idx)||0^12)."""
        x = bytearray(seed)
        x[0] ^= dom
        x[1] ^= tid
        x[2] ^= idx & 0xFF
        x[3] ^= (idx >> 8) & 0xFF
        xb = bytes(x)
        y = self.encrypt_block(xb)
        return bytes(a ^ b for a, b in zip(xb, y))


# =============================================================================
# GF(2^136) = F_2[X] / (X^136 + X^5 + X^3 + X^2 + 1)
# =============================================================================

def gf136_mul(a: int, b: int) -> int:
    """Multiply two 136-bit integers in GF(2^136) mod (X^136 + X^5 + X^3 + X^2 + 1)."""
    if a == 0 or b == 0:
        return 0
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

    hi = prod >> 136
    lo = prod & GF136_MASK
    if hi:
        folded = (hi << 5) ^ (hi << 3) ^ (hi << 2) ^ hi
        hi2 = folded >> 136
        lo ^= folded & GF136_MASK
        if hi2:
            lo ^= (hi2 << 5) ^ (hi2 << 3) ^ (hi2 << 2) ^ hi2
    return lo


# =============================================================================
# FIPS-202 Helpers & Pauli Crystal Expansion
# =============================================================================

def _sha3_256(*parts: bytes) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.digest()


def _shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def _expand_crystal_ciphers(crystal_seed: bytes) -> Tuple[AES128, AES128]:
    k_h = _shake256(b"POLARON128S-V1-HK" + crystal_seed, 16)
    k_j = _shake256(b"POLARON128S-V1-JK" + crystal_seed, 16)
    return AES128(k_h), AES128(k_j)


def _crystal_conductivity(crystal_seed: bytes, s_bytes: bytes) -> bytes:
    """Evaluate 256-bit directional conductivity G(s) (SPEC Section 4.3)."""
    aes_h, aes_j = _expand_crystal_ciphers(crystal_seed)
    h_raw = aes_h.ctr_prg(N_SITES * M_BYTES)
    j_raw = aes_j.ctr_prg(NUM_PAIRS * M_BYTES)

    s_int = int.from_bytes(s_bytes, "little")
    v_int = 0
    for i in range(N_SITES):
        if (s_int >> i) & 1:
            v_int ^= int.from_bytes(h_raw[i * M_BYTES : (i + 1) * M_BYTES], "little")

    p = 0
    for i in range(N_SITES - 1):
        si = (s_int >> i) & 1
        if si:
            for j in range(i + 1, N_SITES):
                if (s_int >> j) & 1:
                    v_int ^= int.from_bytes(j_raw[p * M_BYTES : (p + 1) * M_BYTES], "little")
                p += 1
        else:
            p += N_SITES - 1 - i

    return v_int.to_bytes(M_BYTES, "little")


def _build_gamma_byte_tables(gamma_k: Sequence[int]) -> List[List[int]]:
    """8-bit Four-Russians tables for public linear combination XOR_k bit_k(row) * gamma_k."""
    tables: List[List[int]] = []
    for byte_idx in range(M_BYTES):
        t = [0] * 256
        base = byte_idx * 8
        for b in range(8):
            g = gamma_k[base + b]
            step = 1 << b
            for m in range(step):
                t[m | step] = t[m] ^ g
        tables.append(t)
    return tables


def _combine_row_gamma(row_32b: bytes, tables: Sequence[Sequence[int]]) -> int:
    acc = 0
    for idx in range(M_BYTES):
        acc ^= tables[idx][row_32b[idx]]
    return acc


# =============================================================================
# Consistency Hash & Challenge Derivation
# =============================================================================

def _derive_ch1(h_com: bytes, msg_hash: bytes, pk: bytes) -> Tuple[List[int], List[int]]:
    total = PAD_BITS * MAIN_BYTES + M_DIRS * EXT_BYTES
    raw = _shake256(b"POLARON128S-V1-CH1" + h_com + msg_hash + pk, total)
    off = 0
    h_rows: List[int] = []
    for _ in range(PAD_BITS):
        h_rows.append(int.from_bytes(raw[off : off + MAIN_BYTES], "little"))
        off += MAIN_BYTES
    gamma_k: List[int] = []
    for _ in range(M_DIRS):
        gamma_k.append(int.from_bytes(raw[off : off + EXT_BYTES], "little"))
        off += EXT_BYTES
    return h_rows, gamma_k


def _apply_h_chk(h_rows: Sequence[int], vec_int: int) -> bytes:
    main_part = vec_int & ((1 << MAIN_BITS) - 1)
    pad_part = vec_int >> MAIN_BITS
    out = 0
    for r in range(PAD_BITS):
        if (h_rows[r] & main_part).bit_count() & 1:
            out |= 1 << r
    return (out ^ pad_part).to_bytes(PAD_BYTES, "little")


def _derive_delta(h_eval: bytes, msg_hash: bytes, pk: bytes) -> bytes:
    return _shake256(b"POLARON128S-V1-DELTA" + h_eval + msg_hash + pk, EXT_BYTES)


# =============================================================================
# Public API (SPEC Section 4.4 - 4.6)
# =============================================================================

def _expand_sk(sk_seed: bytes) -> Tuple[bytes, bytes, bytes]:
    if len(sk_seed) != SK_BYTES:
        raise ValueError("sk_seed must be 32 bytes")
    crystal_seed = _shake256(b"POLARON128S-V1-CSEED" + sk_seed, 32)
    s_bytes = _shake256(b"POLARON128S-V1-SK" + sk_seed, N_BYTES)
    v_bytes = _crystal_conductivity(crystal_seed, s_bytes)
    pk = crystal_seed + v_bytes
    return crystal_seed, s_bytes, pk


def keygen_seed(seed: bytes) -> Tuple[bytes, bytes]:
    if len(seed) != SK_BYTES:
        raise ValueError("seed must be 32 bytes")
    _, _, pk = _expand_sk(seed)
    return pk, bytes(seed)


def keygen() -> Tuple[bytes, bytes]:
    return keygen_seed(secrets.token_bytes(SK_BYTES))


def sign_hedged(sk_seed: bytes, msg: bytes, opt_rand: bytes) -> bytes:
    if len(sk_seed) != SK_BYTES or len(opt_rand) != 32:
        raise ValueError("sk_seed and opt_rand must be 32 bytes")

    crystal_seed, s_bytes, pk = _expand_sk(sk_seed)
    s_int = int.from_bytes(s_bytes, "little")
    msg_hash = _sha3_256(b"POLARON128S-V1-MSG", msg)
    sig_salt = _sha3_256(b"POLARON128S-V1-SALT", sk_seed, opt_rand, msg_hash)
    aes_ggm = AES128(_sha3_256(b"POLARON128S-V1-GGMK", sig_salt)[:16])

    trees_nodes: List[List[bytes]] = []
    trees_lc: List[List[bytes]] = []
    u_trees: List[int] = []
    V_planes: List[int] = []

    h_com_h = hashlib.sha3_256()
    h_com_h.update(b"POLARON128S-V1-HCOM")
    h_com_h.update(sig_salt)
    h_com_h.update(pk)
    h_com_h.update(msg_hash)

    for j in range(TAU):
        root = _shake256(b"POLARON128S-V1-ROOT" + sk_seed + sig_salt + bytes([j]), 16)
        nodes: List[bytes] = [b""] * 512
        nodes[1] = root
        for idx in range(1, 256):
            pnode = nodes[idx]
            nodes[2 * idx] = aes_ggm.mmo(pnode, 0x00, j, idx)
            nodes[2 * idx + 1] = aes_ggm.mmo(pnode, 0x01, j, idx)

        t_h = hashlib.sha3_256()
        t_h.update(b"POLARON128S-V1-TCOM" + bytes([j]))

        lcs: List[bytes] = []
        u_j = 0
        v_j = [0] * 8
        for leaf in range(M_LEAVES):
            lseed = nodes[256 + leaf]
            lc = aes_ggm.mmo(lseed, 0x02, j, leaf) + aes_ggm.mmo(lseed, 0x03, j, leaf)
            lcs.append(lc)
            t_h.update(lc)

            raw_lv = b"".join(aes_ggm.mmo(lseed, 0x04 + c, j, leaf) for c in range(5))[:VEC_BYTES]
            r_int = int.from_bytes(raw_lv, "little")
            u_j ^= r_int
            for b in range(8):
                if (leaf >> b) & 1:
                    v_j[b] ^= r_int

        h_com_h.update(t_h.digest())
        trees_nodes.append(nodes)
        trees_lc.append(lcs)
        u_trees.append(u_j)
        V_planes.extend(v_j)

    u0 = u_trees[0]
    n_mask = (1 << N_SITES) - 1
    delta_0 = (s_int ^ (u0 & n_mask)).to_bytes(N_BYTES, "little")
    h_com_h.update(delta_0)

    deltas_align: List[bytes] = []
    for j in range(1, TAU):
        da = (u0 ^ u_trees[j]).to_bytes(VEC_BYTES, "little")
        deltas_align.append(da)
        h_com_h.update(da)

    h_com = h_com_h.digest()

    # Pass 2: Challenge 1
    h_rows, gamma_k = _derive_ch1(h_com, msg_hash, pk)

    # Pass 3: Consistency check + GF(2^136) Pauli crystal evaluation
    u_tilde = _apply_h_chk(h_rows, u0)
    V_tilde = [_apply_h_chk(h_rows, V_planes[t]) for t in range(EXT_BITS)]

    V_s = [0] * N_SITES
    for t in range(EXT_BITS):
        plane = V_planes[t] & n_mask
        bit_t = 1 << t
        tmp = plane
        while tmp:
            lsb = tmp & -tmp
            V_s[lsb.bit_length() - 1] |= bit_t
            tmp ^= lsb

    u_star = (u0 >> N_SITES) & GF136_MASK
    V_star = 0
    for r in range(EXT_BITS):
        v_star_r = 0
        bit_pos = N_SITES + r
        for t in range(EXT_BITS):
            if (V_planes[t] >> bit_pos) & 1:
                v_star_r |= 1 << t
        V_star ^= gf136_mul(v_star_r, 1 << r)

    # Stream H and J with 8-bit Four-Russians combination into GF(2^136)
    aes_h, aes_j = _expand_crystal_ciphers(crystal_seed)
    h_raw = aes_h.ctr_prg(N_SITES * M_BYTES)
    j_raw = aes_j.ctr_prg(NUM_PAIRS * M_BYTES)
    gtab = _build_gamma_byte_tables(gamma_k)

    # A1 accumulator per site: acc_a1[i] = H_tilde[i] ^ XOR_{j>i} s_j J_tilde[i,j] ^ XOR_{l<i} s_l J_tilde[l,i]
    acc_a1 = [
        _combine_row_gamma(h_raw[i * M_BYTES : (i + 1) * M_BYTES], gtab)
        for i in range(N_SITES)
    ]
    A0 = 0
    p = 0
    for i in range(N_SITES - 1):
        si = (s_int >> i) & 1
        row_a0 = 0
        for j in range(i + 1, N_SITES):
            jt = _combine_row_gamma(j_raw[p * M_BYTES : (p + 1) * M_BYTES], gtab)
            p += 1
            if (s_int >> j) & 1:
                acc_a1[i] ^= jt
            if si:
                acc_a1[j] ^= jt
            row_a0 ^= gf136_mul(jt, V_s[j])
        A0 ^= gf136_mul(V_s[i], row_a0)

    A1 = 0
    for i in range(N_SITES):
        A1 ^= gf136_mul(V_s[i], acc_a1[i])

    A1_tilde = (A1 ^ u_star).to_bytes(EXT_BYTES, "little")
    A0_tilde = (A0 ^ V_star).to_bytes(EXT_BYTES, "little")

    h_eval_h = hashlib.sha3_256()
    h_eval_h.update(b"POLARON128S-V1-HEVAL")
    h_eval_h.update(h_com)
    h_eval_h.update(u_tilde)
    for vt in V_tilde:
        h_eval_h.update(vt)
    h_eval_h.update(A1_tilde)
    h_eval_h.update(A0_tilde)
    h_eval = h_eval_h.digest()

    # Pass 4: Challenge 2 (136-bit Delta)
    delta_bytes = _derive_delta(h_eval, msg_hash, pk)

    # Pass 5: Serialize fixed 3,955-byte signature
    sig = bytearray()
    sig.extend(sig_salt)
    sig.extend(h_com)
    sig.extend(h_eval)
    sig.extend(delta_0)
    for da in deltas_align:
        sig.extend(da)
    sig.extend(u_tilde)
    sig.extend(A1_tilde)

    for j in range(TAU):
        hidden = delta_bytes[j]
        cur = 256 + hidden
        for _ in range(TREE_DEPTH):
            sig.extend(trees_nodes[j][cur ^ 1])
            cur >>= 1
        sig.extend(trees_lc[j][hidden])

    assert len(sig) == SIG_BYTES
    return bytes(sig)


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False

    crystal_seed = pk[:32]
    v_int = int.from_bytes(pk[32:], "little")

    off = 0
    sig_salt = sig[off : off + 32]; off += 32
    h_com = sig[off : off + 32]; off += 32
    h_eval = sig[off : off + 32]; off += 32
    delta_0_bytes = sig[off : off + N_BYTES]; off += N_BYTES
    delta_0 = int.from_bytes(delta_0_bytes, "little")

    deltas_align_bytes: List[bytes] = []
    deltas_align: List[int] = []
    for _ in range(TAU - 1):
        dab = sig[off : off + VEC_BYTES]; off += VEC_BYTES
        deltas_align_bytes.append(dab)
        deltas_align.append(int.from_bytes(dab, "little"))

    u_tilde_bytes = sig[off : off + PAD_BYTES]; off += PAD_BYTES
    u_tilde = int.from_bytes(u_tilde_bytes, "little")
    A1_tilde_bytes = sig[off : off + EXT_BYTES]; off += EXT_BYTES
    A1_tilde = int.from_bytes(A1_tilde_bytes, "little")

    msg_hash = _sha3_256(b"POLARON128S-V1-MSG", msg)
    h_rows, gamma_k = _derive_ch1(h_com, msg_hash, pk)
    delta_bytes = _derive_delta(h_eval, msg_hash, pk)
    delta_int = int.from_bytes(delta_bytes, "little")
    aes_ggm = AES128(_sha3_256(b"POLARON128S-V1-GGMK", sig_salt)[:16])

    h_com_h = hashlib.sha3_256()
    h_com_h.update(b"POLARON128S-V1-HCOM")
    h_com_h.update(sig_salt)
    h_com_h.update(pk)
    h_com_h.update(msg_hash)

    Q_aligned: List[int] = []
    V_tilde_rec: List[bytes] = []

    for j in range(TAU):
        path = sig[off : off + TREE_DEPTH * 16]; off += TREE_DEPTH * 16
        hidden_lc = sig[off : off + 32]; off += 32
        hidden = delta_bytes[j]

        nodes: List[bytes | None] = [None] * 512
        cur = 256 + hidden
        for lvl in range(TREE_DEPTH):
            nodes[cur ^ 1] = path[lvl * 16 : (lvl + 1) * 16]
            cur >>= 1
        for idx in range(1, 256):
            pnode = nodes[idx]
            if pnode is not None:
                nodes[2 * idx] = aes_ggm.mmo(pnode, 0x00, j, idx)
                nodes[2 * idx + 1] = aes_ggm.mmo(pnode, 0x01, j, idx)

        t_h = hashlib.sha3_256()
        t_h.update(b"POLARON128S-V1-TCOM" + bytes([j]))

        q_raw = [0] * 8
        for leaf in range(M_LEAVES):
            if leaf == hidden:
                t_h.update(hidden_lc)
                continue
            lseed = nodes[256 + leaf]
            assert lseed is not None
            lc = aes_ggm.mmo(lseed, 0x02, j, leaf) + aes_ggm.mmo(lseed, 0x03, j, leaf)
            t_h.update(lc)

            raw_lv = b"".join(aes_ggm.mmo(lseed, 0x04 + c, j, leaf) for c in range(5))[:VEC_BYTES]
            r_int = int.from_bytes(raw_lv, "little")
            diff = leaf ^ hidden
            for b in range(8):
                if (diff >> b) & 1:
                    q_raw[b] ^= r_int

        h_com_h.update(t_h.digest())

        d_align = 0 if j == 0 else deltas_align[j - 1]
        for b in range(8):
            dbit = (hidden >> b) & 1
            qa = q_raw[b] ^ (d_align if dbit else 0)
            Q_aligned.append(qa)
            hq = int.from_bytes(_apply_h_chk(h_rows, qa), "little")
            V_tilde_rec.append((hq ^ (u_tilde if dbit else 0)).to_bytes(PAD_BYTES, "little"))

    h_com_h.update(delta_0_bytes)
    for dab in deltas_align_bytes:
        h_com_h.update(dab)
    if not hmac.compare_digest(h_com_h.digest(), h_com):
        return False

    n_mask = (1 << N_SITES) - 1
    Q_s = [0] * N_SITES
    for t in range(EXT_BITS):
        dbit = (delta_int >> t) & 1
        plane = (Q_aligned[t] & n_mask) ^ (delta_0 if dbit else 0)
        bit_t = 1 << t
        tmp = plane
        while tmp:
            lsb = tmp & -tmp
            Q_s[lsb.bit_length() - 1] |= bit_t
            tmp ^= lsb

    Q_star = 0
    for r in range(EXT_BITS):
        q_star_r = 0
        bit_pos = N_SITES + r
        for t in range(EXT_BITS):
            if (Q_aligned[t] >> bit_pos) & 1:
                q_star_r |= 1 << t
        Q_star ^= gf136_mul(q_star_r, 1 << r)

    aes_h, aes_j = _expand_crystal_ciphers(crystal_seed)
    h_raw = aes_h.ctr_prg(N_SITES * M_BYTES)
    j_raw = aes_j.ctr_prg(NUM_PAIRS * M_BYTES)
    gtab = _build_gamma_byte_tables(gamma_k)

    lin_raw = 0
    for i in range(N_SITES):
        ht = _combine_row_gamma(h_raw[i * M_BYTES : (i + 1) * M_BYTES], gtab)
        lin_raw ^= gf136_mul(ht, Q_s[i])

    quad_term = 0
    p = 0
    for i in range(N_SITES - 1):
        row_q = 0
        for j in range(i + 1, N_SITES):
            jt = _combine_row_gamma(j_raw[p * M_BYTES : (p + 1) * M_BYTES], gtab)
            p += 1
            row_q ^= gf136_mul(jt, Q_s[j])
        quad_term ^= gf136_mul(Q_s[i], row_q)

    gamma_v = 0
    for k in range(M_DIRS):
        if (v_int >> k) & 1:
            gamma_v ^= gamma_k[k]

    delta_sq = gf136_mul(delta_int, delta_int)
    A0_prime = (
        quad_term
        ^ gf136_mul(delta_int, lin_raw)
        ^ gf136_mul(delta_sq, gamma_v)
        ^ Q_star
        ^ gf136_mul(delta_int, A1_tilde)
    ).to_bytes(EXT_BYTES, "little")

    h_eval_h = hashlib.sha3_256()
    h_eval_h.update(b"POLARON128S-V1-HEVAL")
    h_eval_h.update(h_com)
    h_eval_h.update(u_tilde_bytes)
    for vt in V_tilde_rec:
        h_eval_h.update(vt)
    h_eval_h.update(A1_tilde_bytes)
    h_eval_h.update(A0_prime)

    return hmac.compare_digest(h_eval_h.digest(), h_eval)


if __name__ == "__main__":
    # Quick FIPS-197 AES-128 self-check + Sign/Verify round-trip
    assert AES128(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")).encrypt_block(
        bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    ) == bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    pk, sk = keygen_seed(bytes(range(32)))
    msg = b"Polaron-128s Pauli F_2 self-test"
    sig = sign_hedged(sk, msg, bytes(32))
    assert len(pk) == PK_BYTES and len(sig) == SIG_BYTES
    assert verify(pk, msg, sig)
    bad = bytearray(sig); bad[1200] ^= 1
    assert not verify(pk, msg, bytes(bad))
    print(f"[PASS] Polaron-128s Python reference self-test OK (PK={len(pk)} B, Sig={len(sig)} B)")
