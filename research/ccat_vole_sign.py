"""
CCAT-VOLE (v2): Compact Post-Quantum Digital Signatures via VOLE-in-the-Head
over F_{251^17} and Depth-8 GGM Seed Trees.

Uses the EXACT SAME CrystalEngine (F_251, 88-byte NIST-L1 public key) as
ccat_sign.py, but upgrades from 2-cloud 5-pass SSH (~20.9 KB) to 17-tree
VOLE-in-the-Head over the irreducible extension field:

    K = F_251[X] / (X^17 + X + 14),   |K| = 251^17 ~= 2^135.5

Mathematical summary:
  1. Each of tau = 17 GGM binary seed trees (depth 8, M = 250 active leaves
     indexed p = 1..250) generates an all-but-one vector commitment:
         u_j = sum_{p=1}^{250} r_{j,p},   V_j = -sum_{p=1}^{250} p * r_{j,p}
     When verifier opens all leaves except p = Delta_j in {1..250}, verifier
     computes:
         Q_j = sum_{p != Delta_j} (Delta_j - p) * r_{j,p} = V_j + Delta_j * u_j.
  2. Tree-alignment corrections delta_1..delta_16 align all 17 trees to the same
     secret u_0, and delta_0 = s - u_0 binds u_0 to the secret electron
     placement s in F_251^N. A universal linear check H_chk (B = 18 rows,
     251^18 ~= 2^143.5) enforces consistency across all 17 trees.
  3. Packing the 17 base-field trees as coordinates of K = F_{251^17} yields
     an authenticated extension-field VOLE on every crystal site i:
         Q_i = V_i + s_i * Delta  in K,   where Delta = sum_j Delta_j * X^j.
  4. Evaluating the batched crystal conductivity over K:
         P(Delta) = sum_k gamma_k * (Q^T J^(k) Q + Delta * h^(k)^T Q - Delta^2 * v_k)
     cancels the Delta^2 term identically iff G_k(s) = v_k for all k = 1..m!
     If G(s) != v, P(Delta) - A0_tilde is a non-zero degree-2 polynomial in
     Delta over K (<= 2 roots among 250^17 choices => soundness error < 2^-133.9,
     immune to the Kales-Zaverucha multi-round split-forging attack!).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import List, Sequence, Tuple

from ccat_core import Q, CrystalEngine, CrystalParams, sample_fq_stream
from ccat_sign import CCATPublicKey, CCATSecretKey

# Extension field K = F_251[X] / (X^17 + X + 14)
TAU = 17               # Extension degree (250^17 ~= 2^135.4)
F_CONST = 14           # Verified irreducible trinomial X^17 + X + 14 over F_251
M_LEAVES = 250         # Active leaves p in {1, ..., 250} (strictly nonzero!)
TREE_DEPTH = 8         # 2^8 = 256 leaf slots holding M_LEAVES = 250 active leaves
PAD_LEN = 18           # Universal hash rows B = 18 (251^18 ~= 2^143.5)


# =============================================================================
# Extension Field K = F_251[X] / (X^17 + X + 14) Arithmetic
# =============================================================================

KZero = [0] * TAU


def k_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def k_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def k_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Multiply two elements of K = F_251[X] / (X^17 + X + 14)."""
    res = [0] * (2 * TAU - 1)
    for i in range(TAU):
        ai = a[i]
        if ai:
            for j in range(TAU):
                res[i + j] += ai * b[j]
    # Reduce mod X^17 + X + 14 => X^(17+k) == -X^(1+k) - 14 * X^k
    for i in range(2 * TAU - 2, TAU - 1, -1):
        coef = res[i] % Q
        if coef:
            k = i - TAU
            res[k + 1] -= coef
            res[k] -= F_CONST * coef
    return [res[i] % Q for i in range(TAU)]


def k_mul_x_pow(a: Sequence[int], shift: int) -> List[int]:
    """Multiply element a in K by X^shift mod (X^17 + X + 14), 0 <= shift < 17."""
    if shift == 0:
        return list(a)
    res = [0] * (TAU + shift)
    for i in range(TAU):
        res[i + shift] = a[i]
    for i in range(TAU + shift - 1, TAU - 1, -1):
        coef = res[i] % Q
        if coef:
            k = i - TAU
            res[k + 1] -= coef
            res[k] -= F_CONST * coef
    return [res[i] % Q for i in range(TAU)]


def k_scale_base(scalar: int, a: Sequence[int]) -> List[int]:
    s = scalar % Q
    if s == 0:
        return [0] * TAU
    return [(s * x) % Q for x in a]


# =============================================================================
# Depth-8 GGM Binary Seed Tree (250 Active Leaves, 128-Byte Opening Path)
# =============================================================================

def _ggm_expand_node(node: bytes, sig_salt: bytes, tree_id: int, node_idx: int) -> Tuple[bytes, bytes]:
    """Expand a 16-byte internal tree node into (left_16B, right_16B) via SHAKE256."""
    buf = hashlib.shake_256(
        b"GGM" + sig_salt + bytes([tree_id]) + node_idx.to_bytes(2, "little") + node
    ).digest(32)
    return buf[:16], buf[16:]


def _build_ggm_tree(root_seed: bytes, sig_salt: bytes, tree_id: int) -> List[bytes]:
    """
    Build full 1-indexed binary heap of size 512 (nodes 1..511):
      - node 1 is root_seed
      - leaves sit at indices 256..511 (active leaves are 256..505 for p=1..250)
    """
    nodes: List[bytes] = [b""] * (1 << (TREE_DEPTH + 1))
    nodes[1] = root_seed
    for idx in range(1, 1 << TREE_DEPTH):
        left, right = _ggm_expand_node(nodes[idx], sig_salt, tree_id, idx)
        nodes[2 * idx] = left
        nodes[2 * idx + 1] = right
    return nodes


def _ggm_open_path(nodes: List[bytes], hidden_leaf_0idx: int) -> bytes:
    """
    Return the TREE_DEPTH = 8 sibling 16-byte seeds needed to reconstruct all
    leaves EXCEPT `hidden_leaf_0idx` (128 bytes total).
    """
    cur = (1 << TREE_DEPTH) + hidden_leaf_0idx
    path = bytearray()
    for _ in range(TREE_DEPTH):
        sibling = cur ^ 1
        path.extend(nodes[sibling])
        cur >>= 1
    return bytes(path)


def _ggm_reconstruct_leaves(
    path_bytes: bytes, hidden_leaf_0idx: int, sig_salt: bytes, tree_id: int
) -> List[bytes | None]:
    """
    Reconstruct all M_LEAVES = 250 leaf seeds except `hidden_leaf_0idx`
    (which is left as None) from a 128-byte opening path.
    """
    assert len(path_bytes) == TREE_DEPTH * 16
    nodes: List[bytes | None] = [None] * (1 << (TREE_DEPTH + 1))

    # Place the 8 sibling nodes along the path from bottom up
    cur = (1 << TREE_DEPTH) + hidden_leaf_0idx
    for level in range(TREE_DEPTH):
        sibling = cur ^ 1
        nodes[sibling] = path_bytes[level * 16 : (level + 1) * 16]
        cur >>= 1

    # Expand every populated subtree down to leaves
    for idx in range(1, 1 << TREE_DEPTH):
        node = nodes[idx]
        if node is not None:
            left, right = _ggm_expand_node(node, sig_salt, tree_id, idx)
            nodes[2 * idx] = left
            nodes[2 * idx + 1] = right

    base = 1 << TREE_DEPTH
    return nodes[base : base + M_LEAVES]


def _leaf_commit(sig_salt: bytes, tree_id: int, leaf_0idx: int, leaf_seed: bytes) -> bytes:
    return hashlib.sha3_256(
        b"CCAT-VLC" + sig_salt + bytes([tree_id, leaf_0idx]) + leaf_seed
    ).digest()


def _expand_leaf_vec(leaf_seed: bytes, sig_salt: bytes, tree_id: int, leaf_0idx: int, length: int) -> List[int]:
    return sample_fq_stream(
        leaf_seed,
        b"CCAT-VLV" + sig_salt + bytes([tree_id, leaf_0idx]),
        length,
        Q,
    )


# =============================================================================
# Batched Crystal Evaluation over Extension Field K = F_{251^17}
# =============================================================================

def _crystal_quad_in_k(
    crystal: CrystalEngine, W_cols: List[List[int]], gamma_k: List[List[int]]
) -> List[int]:
    """
    Compute sum_{k=0}^{m-1} gamma_k * (W^T J^(k) W) in K = F_{251^17},
    where W_cols[i] is an element of K (length TAU=17) for each site i in 0..N-1,
    and J^(k) has base-field F_251 coefficients.
    """
    n = crystal.n
    m = crystal.m

    # Precompute pairwise products P[pair_idx] = W[i] * W[j] in K (once for all m directions!)
    # Transpose into P_by_deg[deg][pair_idx] for fast base-field dot products!
    num_pairs = crystal.num_pairs
    P_by_deg = [[0] * num_pairs for _ in range(TAU)]
    p_idx = 0
    for i in range(n):
        wi = W_cols[i]
        for j in range(i, n):
            prod = k_mul(wi, W_cols[j])
            for d in range(TAU):
                P_by_deg[d][p_idx] = prod[d]
            p_idx += 1

    # For each probe direction k, dot base-field J[k] against each of the 17 degrees,
    # then multiply by gamma_k in K and accumulate.
    acc = [0] * TAU
    for k in range(m):
        jk = crystal.J[k]
        qk_val = [
            sum(a * b for a, b in zip(jk, P_by_deg[d])) % Q
            for d in range(TAU)
        ]
        term = k_mul(gamma_k[k], qk_val)
        for d in range(TAU):
            acc[d] = (acc[d] + term[d]) % Q
    return acc


def _crystal_linear_in_k(
    crystal: CrystalEngine, W_cols: List[List[int]], gamma_k: List[List[int]]
) -> List[int]:
    """Compute sum_{k=0}^{m-1} gamma_k * (h^(k)^T W) in K."""
    n = crystal.n
    m = crystal.m
    W_by_deg = [[W_cols[i][d] for i in range(n)] for d in range(TAU)]
    acc = [0] * TAU
    for k in range(m):
        hk = crystal.H[k]
        lk_val = [
            sum(a * b for a, b in zip(hk, W_by_deg[d])) % Q
            for d in range(TAU)
        ]
        term = k_mul(gamma_k[k], lk_val)
        for d in range(TAU):
            acc[d] = (acc[d] + term[d]) % Q
    return acc


def _crystal_a1_in_k(
    crystal: CrystalEngine,
    V_trees: List[List[int]],  # V_trees[j] has length N (base-field vector for tree j)
    s: Sequence[int],          # base-field secret vector of length N
    gamma_k: List[List[int]],
) -> List[int]:
    """
    Compute sum_{k=0}^{m-1} gamma_k * (V^T (J^(k) + J^(k)T) s + h^(k)^T V) in K.
    Because s, J^(k), h^(k) are all in the base field F_251, each tree j
    computes its own base-field coordinate independently!
    """
    m = crystal.m
    # b1_by_tree[j][k] = B_k(V_j, s) + h^(k)^T V_j  (mod Q)
    b1_by_tree: List[List[int]] = []
    for j in range(TAU):
        vj = V_trees[j]
        pol = crystal.polar_interaction(vj, s)
        lin = [sum(a * b for a, b in zip(crystal.H[k], vj)) % Q for k in range(m)]
        b1_by_tree.append([(pol[k] + lin[k]) % Q for k in range(m)])

    acc = [0] * TAU
    for k in range(m):
        elem = [b1_by_tree[j][k] for j in range(TAU)]
        term = k_mul(gamma_k[k], elem)
        for d in range(TAU):
            acc[d] = (acc[d] + term[d]) % Q
    return acc


# =============================================================================
# Universal Consistency Hash H_chk = [ H' | I_{PAD_LEN} ]
# =============================================================================

def _derive_challenge_1(
    h_com: bytes, msg_hash: bytes, pk_bytes: bytes, main_len: int, m_dirs: int
) -> Tuple[List[List[int]], List[List[int]]]:
    """
    Derive Challenge 1 from h_com:
      - H_prime: PAD_LEN x main_len uniform matrix over F_251
      - gamma_k: m_dirs uniform elements of K = F_{251^17}
    """
    total_h = PAD_LEN * main_len
    total_g = m_dirs * TAU
    vals = sample_fq_stream(
        h_com + msg_hash + pk_bytes, b"CCAT-VOLE-CH1", total_h + total_g, Q
    )
    H_prime = [
        vals[r * main_len : (r + 1) * main_len] for r in range(PAD_LEN)
    ]
    g_flat = vals[total_h:]
    gamma_k = [g_flat[k * TAU : (k + 1) * TAU] for k in range(m_dirs)]
    return H_prime, gamma_k


def _apply_h_chk(H_prime: List[List[int]], vec: Sequence[int], main_len: int) -> List[int]:
    """Compute [H' | I_B] * vec mod Q."""
    return [
        (sum(a * b for a, b in zip(H_prime[r], vec[:main_len])) + vec[main_len + r]) % Q
        for r in range(PAD_LEN)
    ]


def _derive_delta(h_eval: bytes, msg_hash: bytes, pk_bytes: bytes) -> List[int]:
    """
    Derive Challenge 2: Delta = (Delta_0, ..., Delta_16) in {1, ..., 250}^17
    (strictly nonzero in every coordinate so every GGM tree opens M_LEAVES-1 leaves).
    """
    vals = sample_fq_stream(
        h_eval + msg_hash + pk_bytes, b"CCAT-VOLE-DELTA", TAU, M_LEAVES
    )
    return [v + 1 for v in vals]


# =============================================================================
# CCAT-VOLE Sign and Verify
# =============================================================================

def vole_sign(sk: CCATSecretKey, message: bytes) -> bytes:
    """
    Produce a compact ~4.36 KB post-quantum CCAT-VOLE signature over `message`.
    Uses the exact same CCATSecretKey / CCATPublicKey (88 B at NIST-L1).
    """
    params = sk.params
    n, m = params.n_sites, params.m_dirs
    main_len = n + TAU             # N witness sites + TAU mask bytes for u* in K
    vec_len = main_len + PAD_LEN   # + PAD_LEN universal-hash blinding bytes

    crystal = CrystalEngine(sk.crystal_seed, params)
    pk_bytes = sk.public_key().to_bytes()
    msg_hash = hashlib.sha3_256(b"CCAT-VOLE-MSG" + message).digest()
    sig_salt = secrets.token_bytes(32)

    # --- Pass 1: Build TAU = 17 depth-8 GGM trees and compute (u_j, V_j) ---
    trees_nodes: List[List[bytes]] = []
    trees_leaf_coms: List[List[bytes]] = []
    u_trees: List[List[int]] = []
    V_trees: List[List[int]] = []

    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-VOLE-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    for j in range(TAU):
        root_seed = secrets.token_bytes(16)
        nodes = _build_ggm_tree(root_seed, sig_salt, j)
        base = 1 << TREE_DEPTH
        leaf_coms: List[bytes] = []
        u_j = [0] * vec_len
        v_j = [0] * vec_len

        tree_com_hasher = hashlib.sha3_256()
        tree_com_hasher.update(b"CCAT-VOLE-TCOM")
        tree_com_hasher.update(bytes([j]))

        for leaf_0idx in range(M_LEAVES):
            lseed = nodes[base + leaf_0idx]
            lc = _leaf_commit(sig_salt, j, leaf_0idx, lseed)
            leaf_coms.append(lc)
            tree_com_hasher.update(lc)

            r_vec = _expand_leaf_vec(lseed, sig_salt, j, leaf_0idx, vec_len)
            p_val = leaf_0idx + 1  # in {1, ..., 250}
            for idx in range(vec_len):
                rv = r_vec[idx]
                u_j[idx] = (u_j[idx] + rv) % Q
                v_j[idx] = (v_j[idx] - p_val * rv) % Q

        h_com_hasher.update(tree_com_hasher.digest())
        trees_nodes.append(nodes)
        trees_leaf_coms.append(leaf_coms)
        u_trees.append(u_j)
        V_trees.append(v_j)

    # Alignment corrections:
    # - delta_0 = s - u_0[:n]  (length N: binds u_0[:n] to secret electron placement s)
    # - delta_j = u_0 - u_j    (length vec_len, for j = 1..TAU-1: aligns all trees to u_0)
    u0 = u_trees[0]
    delta_0 = [(sk.s[i] - u0[i]) % Q for i in range(n)]
    deltas_align: List[List[int]] = []
    h_com_hasher.update(bytes(delta_0))
    for j in range(1, TAU):
        dj = [(u0[i] - u_trees[j][i]) % Q for i in range(vec_len)]
        deltas_align.append(dj)
        h_com_hasher.update(bytes(dj))

    h_com = h_com_hasher.digest()

    # --- Pass 2: Challenge 1 (Consistency hash H' and directional batch gamma in K^m) ---
    H_prime, gamma_k = _derive_challenge_1(h_com, msg_hash, pk_bytes, main_len, m)

    # --- Pass 3: Compute consistency proof + extension-field quadratic proof ---
    u_tilde = _apply_h_chk(H_prime, u0, main_len)
    V_tilde_list = [_apply_h_chk(H_prime, V_trees[j], main_len) for j in range(TAU)]

    # Extract witness VOLE V_s (length N) and mask VOLE (u*, V*) in K
    V_s_trees = [V_trees[j][:n] for j in range(TAU)]
    V_s_cols = [[V_trees[j][i] for j in range(TAU)] for i in range(n)]

    # u* = sum_{r=0}^{16} u0[n + r] * X^r in K
    u_star = u0[n : n + TAU]
    # V* = sum_{r=0}^{16} V^*_r * X^r in K, where V^*_r = [V_trees[j][n+r] for j in 0..16]
    V_star = [0] * TAU
    for r in range(TAU):
        v_star_r = [V_trees[j][n + r] for j in range(TAU)]
        shifted = k_mul_x_pow(v_star_r, r)
        V_star = k_add(V_star, shifted)

    A1 = _crystal_a1_in_k(crystal, V_s_trees, sk.s, gamma_k)
    A0 = _crystal_quad_in_k(crystal, V_s_cols, gamma_k)

    A1_tilde = k_add(A1, u_star)
    A0_tilde = k_add(A0, V_star)

    h_eval_hasher = hashlib.sha3_256()
    h_eval_hasher.update(b"CCAT-VOLE-HEVAL")
    h_eval_hasher.update(h_com)
    h_eval_hasher.update(bytes(u_tilde))
    for vt in V_tilde_list:
        h_eval_hasher.update(bytes(vt))
    h_eval_hasher.update(bytes(A1_tilde))
    h_eval_hasher.update(bytes(A0_tilde))
    h_eval = h_eval_hasher.digest()

    # --- Pass 4: Challenge 2 (Delta in {1..250}^17 subset of K) ---
    delta_chal = _derive_delta(h_eval, msg_hash, pk_bytes)

    # --- Pass 5: Open all 17 GGM trees at hidden leaves (Delta_j - 1) ---
    out = bytearray()
    out.extend(sig_salt)          # 32 B
    out.extend(h_com)             # 32 B
    out.extend(h_eval)            # 32 B
    out.extend(bytes(delta_0))    # N B
    for dj in deltas_align:
        out.extend(bytes(dj))     # (TAU - 1) * vec_len B
    out.extend(bytes(u_tilde))    # PAD_LEN B
    out.extend(bytes(A1_tilde))   # TAU B
    for j in range(TAU):
        hidden_0idx = delta_chal[j] - 1
        out.extend(_ggm_open_path(trees_nodes[j], hidden_0idx))  # 128 B
        out.extend(trees_leaf_coms[j][hidden_0idx])              # 32 B

    return bytes(out)


def vole_verify(pk: CCATPublicKey, message: bytes, signature: bytes) -> bool:
    """
    Verify a serialized CCAT-VOLE signature against `pk` and `message`.
    """
    params = pk.params
    n, m = params.n_sites, params.m_dirs
    if len(pk.v) != m or any(x >= Q for x in pk.v):
        return False

    main_len = n + TAU
    vec_len = main_len + PAD_LEN
    expected_len = (
        96
        + n
        + (TAU - 1) * vec_len
        + PAD_LEN
        + TAU
        + TAU * (TREE_DEPTH * 16 + 32)
    )
    if len(signature) != expected_len:
        return False

    # Parse fixed-offset signature fields
    off = 0
    sig_salt = signature[off : off + 32]; off += 32
    h_com = signature[off : off + 32]; off += 32
    h_eval = signature[off : off + 32]; off += 32

    delta_0_raw = signature[off : off + n]; off += n
    if any(x >= Q for x in delta_0_raw):
        return False
    delta_0 = list(delta_0_raw)

    deltas_align: List[List[int]] = []
    for _ in range(TAU - 1):
        chunk = signature[off : off + vec_len]; off += vec_len
        if any(x >= Q for x in chunk):
            return False
        deltas_align.append(list(chunk))

    u_tilde_raw = signature[off : off + PAD_LEN]; off += PAD_LEN
    A1_tilde_raw = signature[off : off + TAU]; off += TAU
    if any(x >= Q for x in u_tilde_raw) or any(x >= Q for x in A1_tilde_raw):
        return False
    u_tilde = list(u_tilde_raw)
    A1_tilde = list(A1_tilde_raw)

    pk_bytes = pk.to_bytes()
    msg_hash = hashlib.sha3_256(b"CCAT-VOLE-MSG" + message).digest()

    H_prime, gamma_k = _derive_challenge_1(h_com, msg_hash, pk_bytes, main_len, m)
    delta_chal = _derive_delta(h_eval, msg_hash, pk_bytes)

    # Reconstruct all 17 GGM trees, verify commitments, and compute Q_j
    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-VOLE-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    Q_aligned_trees: List[List[int]] = []
    V_tilde_reconstructed: List[List[int]] = []

    for j in range(TAU):
        path_bytes = signature[off : off + TREE_DEPTH * 16]; off += TREE_DEPTH * 16
        hidden_lc = signature[off : off + 32]; off += 32

        dj_val = delta_chal[j]
        hidden_0idx = dj_val - 1
        leaves = _ggm_reconstruct_leaves(path_bytes, hidden_0idx, sig_salt, j)

        tree_com_hasher = hashlib.sha3_256()
        tree_com_hasher.update(b"CCAT-VOLE-TCOM")
        tree_com_hasher.update(bytes([j]))

        q_raw = [0] * vec_len
        for leaf_0idx in range(M_LEAVES):
            if leaf_0idx == hidden_0idx:
                tree_com_hasher.update(hidden_lc)
                continue
            lseed = leaves[leaf_0idx]
            assert lseed is not None
            tree_com_hasher.update(_leaf_commit(sig_salt, j, leaf_0idx, lseed))

            r_vec = _expand_leaf_vec(lseed, sig_salt, j, leaf_0idx, vec_len)
            coeff = (dj_val - (leaf_0idx + 1)) % Q
            for idx in range(vec_len):
                q_raw[idx] = (q_raw[idx] + coeff * r_vec[idx]) % Q

        h_com_hasher.update(tree_com_hasher.digest())

        # Align Q_j to u_0: Q_aligned_j = Q_j + Delta_j * delta_align_j
        if j == 0:
            q_aligned = q_raw
        else:
            d_align = deltas_align[j - 1]
            q_aligned = [(q_raw[idx] + dj_val * d_align[idx]) % Q for idx in range(vec_len)]

        Q_aligned_trees.append(q_aligned)

        # Reconstruct V_tilde_j = H_chk * Q_aligned_j - Delta_j * u_tilde (mod Q)
        hq = _apply_h_chk(H_prime, q_aligned, main_len)
        vt = [(hq[r] - dj_val * u_tilde[r]) % Q for r in range(PAD_LEN)]
        V_tilde_reconstructed.append(vt)

    h_com_hasher.update(bytes(delta_0))
    for dj in deltas_align:
        h_com_hasher.update(bytes(dj))
    h_com_prime = h_com_hasher.digest()

    if not hmac.compare_digest(h_com_prime, h_com):
        return False

    # Bind witness VOLE: Q_s_j[i] = Q_aligned_j[i] + Delta_j * delta_0[i] = V_j[i] + Delta_j * s[i]
    Q_s_cols: List[List[int]] = [
        [(Q_aligned_trees[j][i] + delta_chal[j] * delta_0[i]) % Q for j in range(TAU)]
        for i in range(n)
    ]

    # Mask VOLE Q* = sum_{r=0}^{16} Q^*_r * X^r = V* + u* * Delta in K
    Q_star = [0] * TAU
    for r in range(TAU):
        q_star_r = [Q_aligned_trees[j][n + r] for j in range(TAU)]
        Q_star = k_add(Q_star, k_mul_x_pow(q_star_r, r))

    crystal = CrystalEngine(pk.crystal_seed, params)

    # Evaluate batched extension-field crystal equation:
    # A0_tilde' = sum_k gamma_k * (Q_s^T J^(k) Q_s + Delta * h^(k)^T Q_s - Delta^2 * v_k)
    #             + Q* - Delta * A1_tilde  in K
    delta_sq = k_mul(delta_chal, delta_chal)
    quad_term = _crystal_quad_in_k(crystal, Q_s_cols, gamma_k)
    lin_term = k_mul(delta_chal, _crystal_linear_in_k(crystal, Q_s_cols, gamma_k))

    # sum_k gamma_k * v_k in K
    gamma_v = [0] * TAU
    for k in range(m):
        gamma_v = k_add(gamma_v, k_scale_base(pk.v[k], gamma_k[k]))
    const_term = k_mul(delta_sq, gamma_v)

    A0_tilde_prime = k_add(quad_term, lin_term)
    A0_tilde_prime = k_sub(A0_tilde_prime, const_term)
    A0_tilde_prime = k_add(A0_tilde_prime, Q_star)
    A0_tilde_prime = k_sub(A0_tilde_prime, k_mul(delta_chal, A1_tilde))

    h_eval_hasher = hashlib.sha3_256()
    h_eval_hasher.update(b"CCAT-VOLE-HEVAL")
    h_eval_hasher.update(h_com)
    h_eval_hasher.update(bytes(u_tilde))
    for vt in V_tilde_reconstructed:
        h_eval_hasher.update(bytes(vt))
    h_eval_hasher.update(bytes(A1_tilde))
    h_eval_hasher.update(bytes(A0_tilde_prime))
    h_eval_prime = h_eval_hasher.digest()

    return hmac.compare_digest(h_eval_prime, h_eval)
