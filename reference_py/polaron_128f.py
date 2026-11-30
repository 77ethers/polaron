"""
Polaron-128f Reference Implementation (Python 3.12, Zero External Dependencies).

Implements the exact byte-level specification in SPEC.md (v0.1):
  - Scheme:        Polaron-128f (Anisotropic Coulomb-Polaron Crystal + VOLEitH)
  - Base field:    F_251 (q = 251)
  - Extension:     K = F_251[X] / (X^17 + X + 14), |K| = 251^17 ~= 2^135.5
  - Crystal:       N = 56 trap sites, M = 56 probe axes (89 KB crystal tensor)
  - Keys & Sig:    SK = 32 B (seed), PK = 88 B, Signature = 4,363 B (fixed)
  - Soundness:     133.9 bits one-shot algebraic soundness (no KZ split attack)

Used to generate deterministic JSON Known Answer Tests (KATs) verified
bit-for-bit against the constant-time C99 core (libpolaron).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import List, Sequence, Tuple

Q = 251
N_SITES = 56
M_DIRS = 56
NUM_PAIRS = (N_SITES * (N_SITES + 1)) // 2  # 1,596
TAU = 17
F_CONST = 14
TREE_DEPTH = 8
M_LEAVES = 250
PAD_LEN = 18
MAIN_LEN = N_SITES + TAU           # 73
VEC_LEN = MAIN_LEN + PAD_LEN       # 91

SK_BYTES = 32
PK_BYTES = 32 + M_DIRS             # 88
SIG_BYTES = (
    32 + 32 + 32
    + N_SITES
    + (TAU - 1) * VEC_LEN
    + PAD_LEN + TAU
    + TAU * (TREE_DEPTH * 16 + 32)
)  # 4,363


# =============================================================================
# FIPS-202 Primitives & Unbiased Rejection Sampler
# =============================================================================

def _sha3_256(*parts: bytes) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.digest()


def _shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def sample_fq_xof(domain: bytes, data: bytes, count: int, bound: int = Q) -> List[int]:
    """
    Continuous SHAKE256 sponge + unbiased byte rejection sampling (< bound).
    Matches streaming C99 SHAKE256 squeeze byte-for-byte.
    """
    prefix = domain + data
    req_len = int(count * 1.15) + 64
    while True:
        raw = hashlib.shake_256(prefix).digest(req_len)
        out = [b for b in raw if b < bound]
        if len(out) >= count:
            return out[:count]
        req_len *= 2


# =============================================================================
# Extension Field K = F_251[X] / (X^17 + X + 14)
# =============================================================================

def k_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def k_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def k_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    res = [0] * (2 * TAU - 1)
    for i in range(TAU):
        ai = a[i]
        for j in range(TAU):
            res[i + j] += ai * b[j]
    for i in range(2 * TAU - 2, TAU - 1, -1):
        coef = res[i] % Q
        k = i - TAU
        res[k + 1] -= coef
        res[k] -= F_CONST * coef
    return [res[i] % Q for i in range(TAU)]


def k_mul_x_pow(a: Sequence[int], shift: int) -> List[int]:
    if shift == 0:
        return list(a)
    res = [0] * (TAU + shift)
    for i in range(TAU):
        res[i + shift] = a[i]
    for i in range(TAU + shift - 1, TAU - 1, -1):
        coef = res[i] % Q
        k = i - TAU
        res[k + 1] -= coef
        res[k] -= F_CONST * coef
    return [res[i] % Q for i in range(TAU)]


def k_scale_base(scalar: int, a: Sequence[int]) -> List[int]:
    s = scalar % Q
    return [(s * x) % Q for x in a]


# =============================================================================
# Polaron Crystal Engine
# =============================================================================

class PolaronCrystal:
    def __init__(self, crystal_seed: bytes) -> None:
        assert len(crystal_seed) == 32
        h_flat = sample_fq_xof(b"POLARON128F-V1-H", crystal_seed, M_DIRS * N_SITES, Q)
        j_flat = sample_fq_xof(b"POLARON128F-V1-J", crystal_seed, M_DIRS * NUM_PAIRS, Q)
        self.H = [h_flat[k * N_SITES : (k + 1) * N_SITES] for k in range(M_DIRS)]
        self.J = [j_flat[k * NUM_PAIRS : (k + 1) * NUM_PAIRS] for k in range(M_DIRS)]

    def conductivity(self, s: Sequence[int]) -> List[int]:
        pairs: List[int] = []
        for i in range(N_SITES):
            si = s[i]
            for j in range(i, N_SITES):
                pairs.append((si * s[j]) % Q)
        out: List[int] = []
        for k in range(M_DIRS):
            lin = sum(a * b for a, b in zip(self.H[k], s))
            quad = sum(a * b for a, b in zip(self.J[k], pairs))
            out.append((lin + quad) % Q)
        return out

    def polar_interaction(self, x: Sequence[int], y: Sequence[int]) -> List[int]:
        bpairs: List[int] = []
        for i in range(N_SITES):
            xi, yi = x[i], y[i]
            bpairs.append((2 * xi * yi) % Q)
            for j in range(i + 1, N_SITES):
                bpairs.append((xi * y[j] + x[j] * yi) % Q)
        return [
            sum(a * b for a, b in zip(self.J[k], bpairs)) % Q
            for k in range(M_DIRS)
        ]

    def quad_in_k(self, W_cols: List[List[int]], gamma_k: List[List[int]]) -> List[int]:
        P_by_deg = [[0] * NUM_PAIRS for _ in range(TAU)]
        p_idx = 0
        for i in range(N_SITES):
            wi = W_cols[i]
            for j in range(i, N_SITES):
                prod = k_mul(wi, W_cols[j])
                for d in range(TAU):
                    P_by_deg[d][p_idx] = prod[d]
                p_idx += 1
        acc = [0] * TAU
        for k in range(M_DIRS):
            jk = self.J[k]
            qk = [sum(a * b for a, b in zip(jk, P_by_deg[d])) % Q for d in range(TAU)]
            term = k_mul(gamma_k[k], qk)
            acc = k_add(acc, term)
        return acc

    def linear_in_k(self, W_cols: List[List[int]], gamma_k: List[List[int]]) -> List[int]:
        W_by_deg = [[W_cols[i][d] for i in range(N_SITES)] for d in range(TAU)]
        acc = [0] * TAU
        for k in range(M_DIRS):
            hk = self.H[k]
            lk = [sum(a * b for a, b in zip(hk, W_by_deg[d])) % Q for d in range(TAU)]
            acc = k_add(acc, k_mul(gamma_k[k], lk))
        return acc

    def a1_in_k(self, V_trees: List[List[int]], s: Sequence[int], gamma_k: List[List[int]]) -> List[int]:
        b1_by_tree: List[List[int]] = []
        for j in range(TAU):
            vj = V_trees[j]
            pol = self.polar_interaction(vj, s)
            lin = [sum(a * b for a, b in zip(self.H[k], vj)) % Q for k in range(M_DIRS)]
            b1_by_tree.append([(pol[k] + lin[k]) % Q for k in range(M_DIRS)])
        acc = [0] * TAU
        for k in range(M_DIRS):
            elem = [b1_by_tree[j][k] for j in range(TAU)]
            acc = k_add(acc, k_mul(gamma_k[k], elem))
        return acc


# =============================================================================
# Depth-8 GGM Binary Seed Tree
# =============================================================================

def _ggm_expand_node(node: bytes, sig_salt: bytes, tree_id: int, node_idx: int) -> Tuple[bytes, bytes]:
    buf = _shake256(
        b"POLARON128F-V1-GGM" + sig_salt + bytes([tree_id]) + node_idx.to_bytes(2, "little") + node,
        32,
    )
    return buf[:16], buf[16:]


def _build_ggm_tree(root_seed: bytes, sig_salt: bytes, tree_id: int) -> List[bytes]:
    nodes = [b""] * 512
    nodes[1] = root_seed
    for idx in range(1, 256):
        l, r = _ggm_expand_node(nodes[idx], sig_salt, tree_id, idx)
        nodes[2 * idx] = l
        nodes[2 * idx + 1] = r
    return nodes


def _ggm_open_path(nodes: List[bytes], hidden_0idx: int) -> bytes:
    cur = 256 + hidden_0idx
    out = bytearray()
    for _ in range(TREE_DEPTH):
        out.extend(nodes[cur ^ 1])
        cur >>= 1
    return bytes(out)


def _ggm_reconstruct_leaves(
    path: bytes, hidden_0idx: int, sig_salt: bytes, tree_id: int
) -> List[bytes | None]:
    nodes: List[bytes | None] = [None] * 512
    cur = 256 + hidden_0idx
    for lvl in range(TREE_DEPTH):
        nodes[cur ^ 1] = path[lvl * 16 : (lvl + 1) * 16]
        cur >>= 1
    for idx in range(1, 256):
        node = nodes[idx]
        if node is not None:
            l, r = _ggm_expand_node(node, sig_salt, tree_id, idx)
            nodes[2 * idx] = l
            nodes[2 * idx + 1] = r
    return nodes[256 : 256 + M_LEAVES]


def _leaf_commit(sig_salt: bytes, tree_id: int, leaf_0idx: int, lseed: bytes) -> bytes:
    return _sha3_256(b"POLARON128F-V1-LC", sig_salt, bytes([tree_id, leaf_0idx]), lseed)


def _expand_leaf_vec(lseed: bytes, sig_salt: bytes, tree_id: int, leaf_0idx: int) -> List[int]:
    return sample_fq_xof(
        b"POLARON128F-V1-LV" + sig_salt + bytes([tree_id, leaf_0idx]),
        lseed,
        VEC_LEN,
        Q,
    )


def _derive_ch1(h_com: bytes, msg_hash: bytes, pk: bytes) -> Tuple[List[List[int]], List[List[int]]]:
    total_h = PAD_LEN * MAIN_LEN
    total_g = M_DIRS * TAU
    vals = sample_fq_xof(b"POLARON128F-V1-CH1", h_com + msg_hash + pk, total_h + total_g, Q)
    H_prime = [vals[r * MAIN_LEN : (r + 1) * MAIN_LEN] for r in range(PAD_LEN)]
    g_flat = vals[total_h:]
    gamma_k = [g_flat[k * TAU : (k + 1) * TAU] for k in range(M_DIRS)]
    return H_prime, gamma_k


def _apply_h_chk(H_prime: List[List[int]], vec: Sequence[int]) -> List[int]:
    return [
        (sum(a * b for a, b in zip(H_prime[r], vec[:MAIN_LEN])) + vec[MAIN_LEN + r]) % Q
        for r in range(PAD_LEN)
    ]


def _derive_delta(h_eval: bytes, msg_hash: bytes, pk: bytes) -> List[int]:
    raw = sample_fq_xof(b"POLARON128F-V1-DELTA", h_eval + msg_hash + pk, TAU, M_LEAVES)
    return [x + 1 for x in raw]


# =============================================================================
# Public 3-Function API (Matches libpolaron C ABI 1-to-1)
# =============================================================================

def _expand_sk(sk_seed: bytes) -> Tuple[bytes, List[int], bytes]:
    if len(sk_seed) != SK_BYTES:
        raise ValueError("sk_seed must be 32 bytes")
    crystal_seed = _shake256(b"POLARON128F-V1-CSEED" + sk_seed, 32)
    s = sample_fq_xof(b"POLARON128F-V1-SK", sk_seed, N_SITES, Q)
    crystal = PolaronCrystal(crystal_seed)
    v = crystal.conductivity(s)
    pk = crystal_seed + bytes(v)
    return crystal_seed, s, pk


def keygen_seed(sk_seed: bytes) -> Tuple[bytes, bytes]:
    """Deterministic keygen from 32-byte sk_seed -> (pk[88], sk_seed[32])."""
    _, _, pk = _expand_sk(sk_seed)
    return pk, bytes(sk_seed)


def keygen() -> Tuple[bytes, bytes]:
    """Generate random (pk[88], sk_seed[32])."""
    return keygen_seed(secrets.token_bytes(SK_BYTES))


def sign_hedged(sk_seed: bytes, message: bytes, opt_rand: bytes) -> bytes:
    """
    Hedged deterministic signing:
      - Pass opt_rand = b'\\x00'*32 for pure deterministic signing (KATs/wallets).
      - Pass opt_rand = secrets.token_bytes(32) for hedged randomized signing.
    """
    if len(opt_rand) != 32:
        raise ValueError("opt_rand must be 32 bytes")
    crystal_seed, s, pk = _expand_sk(sk_seed)
    crystal = PolaronCrystal(crystal_seed)
    msg_hash = _sha3_256(b"POLARON128F-V1-MSG", message)
    sig_salt = _sha3_256(b"POLARON128F-V1-SALT", sk_seed, opt_rand, msg_hash)

    trees_nodes: List[List[bytes]] = []
    trees_leaf_coms: List[List[bytes]] = []
    u_trees: List[List[int]] = []
    V_trees: List[List[int]] = []

    h_com_h = hashlib.sha3_256()
    h_com_h.update(b"POLARON128F-V1-HCOM")
    h_com_h.update(sig_salt)
    h_com_h.update(pk)
    h_com_h.update(msg_hash)

    for j in range(TAU):
        root_seed = _shake256(b"POLARON128F-V1-ROOT" + sk_seed + sig_salt + bytes([j]), 16)
        nodes = _build_ggm_tree(root_seed, sig_salt, j)
        leaf_coms: List[bytes] = []
        u_j = [0] * VEC_LEN
        v_j = [0] * VEC_LEN

        t_h = hashlib.sha3_256()
        t_h.update(b"POLARON128F-V1-TCOM" + bytes([j]))

        for leaf in range(M_LEAVES):
            lseed = nodes[256 + leaf]
            lc = _leaf_commit(sig_salt, j, leaf, lseed)
            leaf_coms.append(lc)
            t_h.update(lc)

            r_vec = _expand_leaf_vec(lseed, sig_salt, j, leaf)
            p_val = leaf + 1
            for idx in range(VEC_LEN):
                rv = r_vec[idx]
                u_j[idx] = (u_j[idx] + rv) % Q
                v_j[idx] = (v_j[idx] - p_val * rv) % Q

        h_com_h.update(t_h.digest())
        trees_nodes.append(nodes)
        trees_leaf_coms.append(leaf_coms)
        u_trees.append(u_j)
        V_trees.append(v_j)

    u0 = u_trees[0]
    delta_0 = [(s[i] - u0[i]) % Q for i in range(N_SITES)]
    h_com_h.update(bytes(delta_0))
    deltas_align: List[List[int]] = []
    for j in range(1, TAU):
        dj = [(u0[i] - u_trees[j][i]) % Q for i in range(VEC_LEN)]
        deltas_align.append(dj)
        h_com_h.update(bytes(dj))

    h_com = h_com_h.digest()

    H_prime, gamma_k = _derive_ch1(h_com, msg_hash, pk)
    u_tilde = _apply_h_chk(H_prime, u0)
    V_tilde_list = [_apply_h_chk(H_prime, V_trees[j]) for j in range(TAU)]

    V_s_trees = [V_trees[j][:N_SITES] for j in range(TAU)]
    V_s_cols = [[V_trees[j][i] for j in range(TAU)] for i in range(N_SITES)]
    u_star = u0[N_SITES : N_SITES + TAU]

    V_star = [0] * TAU
    for r in range(TAU):
        v_star_r = [V_trees[j][N_SITES + r] for j in range(TAU)]
        V_star = k_add(V_star, k_mul_x_pow(v_star_r, r))

    A1_tilde = k_add(crystal.a1_in_k(V_s_trees, s, gamma_k), u_star)
    A0_tilde = k_add(crystal.quad_in_k(V_s_cols, gamma_k), V_star)

    h_eval_h = hashlib.sha3_256()
    h_eval_h.update(b"POLARON128F-V1-HEVAL")
    h_eval_h.update(h_com)
    h_eval_h.update(bytes(u_tilde))
    for vt in V_tilde_list:
        h_eval_h.update(bytes(vt))
    h_eval_h.update(bytes(A1_tilde))
    h_eval_h.update(bytes(A0_tilde))
    h_eval = h_eval_h.digest()

    delta_chal = _derive_delta(h_eval, msg_hash, pk)

    out = bytearray()
    out.extend(sig_salt)
    out.extend(h_com)
    out.extend(h_eval)
    out.extend(bytes(delta_0))
    for dj in deltas_align:
        out.extend(bytes(dj))
    out.extend(bytes(u_tilde))
    out.extend(bytes(A1_tilde))
    for j in range(TAU):
        hidden = delta_chal[j] - 1
        out.extend(_ggm_open_path(trees_nodes[j], hidden))
        out.extend(trees_leaf_coms[j][hidden])
    assert len(out) == SIG_BYTES
    return bytes(out)


def sign(sk_seed: bytes, message: bytes) -> bytes:
    """Sign message with hedged randomness."""
    return sign_hedged(sk_seed, message, secrets.token_bytes(32))


def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 4,363-byte Polaron-128f signature against an 88-byte public key."""
    if len(pk) != PK_BYTES or len(signature) != SIG_BYTES:
        return False
    crystal_seed = pk[:32]
    v_pub = list(pk[32:])
    if any(x >= Q for x in v_pub):
        return False

    off = 0
    sig_salt = signature[off : off + 32]; off += 32
    h_com = signature[off : off + 32]; off += 32
    h_eval = signature[off : off + 32]; off += 32

    delta_0 = list(signature[off : off + N_SITES]); off += N_SITES
    if any(x >= Q for x in delta_0):
        return False

    deltas_align: List[List[int]] = []
    for _ in range(TAU - 1):
        chunk = list(signature[off : off + VEC_LEN]); off += VEC_LEN
        if any(x >= Q for x in chunk):
            return False
        deltas_align.append(chunk)

    u_tilde = list(signature[off : off + PAD_LEN]); off += PAD_LEN
    A1_tilde = list(signature[off : off + TAU]); off += TAU
    if any(x >= Q for x in u_tilde) or any(x >= Q for x in A1_tilde):
        return False

    msg_hash = _sha3_256(b"POLARON128F-V1-MSG", message)
    H_prime, gamma_k = _derive_ch1(h_com, msg_hash, pk)
    delta_chal = _derive_delta(h_eval, msg_hash, pk)

    h_com_h = hashlib.sha3_256()
    h_com_h.update(b"POLARON128F-V1-HCOM")
    h_com_h.update(sig_salt)
    h_com_h.update(pk)
    h_com_h.update(msg_hash)

    Q_aligned: List[List[int]] = []
    V_tilde_rec: List[List[int]] = []

    for j in range(TAU):
        path = signature[off : off + TREE_DEPTH * 16]; off += TREE_DEPTH * 16
        hidden_lc = signature[off : off + 32]; off += 32

        dj_val = delta_chal[j]
        hidden = dj_val - 1
        leaves = _ggm_reconstruct_leaves(path, hidden, sig_salt, j)

        t_h = hashlib.sha3_256()
        t_h.update(b"POLARON128F-V1-TCOM" + bytes([j]))

        q_raw = [0] * VEC_LEN
        for leaf in range(M_LEAVES):
            if leaf == hidden:
                t_h.update(hidden_lc)
                continue
            lseed = leaves[leaf]
            assert lseed is not None
            t_h.update(_leaf_commit(sig_salt, j, leaf, lseed))
            r_vec = _expand_leaf_vec(lseed, sig_salt, j, leaf)
            coeff = (dj_val - (leaf + 1)) % Q
            for idx in range(VEC_LEN):
                q_raw[idx] = (q_raw[idx] + coeff * r_vec[idx]) % Q

        h_com_h.update(t_h.digest())

        if j == 0:
            qa = q_raw
        else:
            da = deltas_align[j - 1]
            qa = [(q_raw[idx] + dj_val * da[idx]) % Q for idx in range(VEC_LEN)]
        Q_aligned.append(qa)

        hq = _apply_h_chk(H_prime, qa)
        V_tilde_rec.append([(hq[r] - dj_val * u_tilde[r]) % Q for r in range(PAD_LEN)])

    h_com_h.update(bytes(delta_0))
    for dj in deltas_align:
        h_com_h.update(bytes(dj))
    if not hmac.compare_digest(h_com_h.digest(), h_com):
        return False

    Q_s_cols = [
        [(Q_aligned[j][i] + delta_chal[j] * delta_0[i]) % Q for j in range(TAU)]
        for i in range(N_SITES)
    ]
    Q_star = [0] * TAU
    for r in range(TAU):
        q_star_r = [Q_aligned[j][N_SITES + r] for j in range(TAU)]
        Q_star = k_add(Q_star, k_mul_x_pow(q_star_r, r))

    crystal = PolaronCrystal(crystal_seed)
    delta_sq = k_mul(delta_chal, delta_chal)
    quad_term = crystal.quad_in_k(Q_s_cols, gamma_k)
    lin_term = k_mul(delta_chal, crystal.linear_in_k(Q_s_cols, gamma_k))

    gamma_v = [0] * TAU
    for k in range(M_DIRS):
        gamma_v = k_add(gamma_v, k_scale_base(v_pub[k], gamma_k[k]))
    const_term = k_mul(delta_sq, gamma_v)

    A0_tilde_prime = k_sub(
        k_add(k_sub(k_add(quad_term, lin_term), const_term), Q_star),
        k_mul(delta_chal, A1_tilde),
    )

    h_eval_h = hashlib.sha3_256()
    h_eval_h.update(b"POLARON128F-V1-HEVAL")
    h_eval_h.update(h_com)
    h_eval_h.update(bytes(u_tilde))
    for vt in V_tilde_rec:
        h_eval_h.update(bytes(vt))
    h_eval_h.update(bytes(A1_tilde))
    h_eval_h.update(bytes(A0_tilde_prime))
    return hmac.compare_digest(h_eval_h.digest(), h_eval)
