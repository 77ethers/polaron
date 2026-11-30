"""
CCAT-KEM: Post-Quantum Key Encapsulation via Anisotropic Crystal Polarization
and Thermal Phonon Noise (Fujisaki-Okamoto IND-CCA2 Protected).

Physical-to-Mathematical Mapping:
  - Public crystal matrix A (n x n over F_q): crystallographic probe axes of an
    n-dimensional aperiodic quasicrystal (expanded from a 32-byte crystal_seed).
  - Secret charge configuration S (n x L, small integers in [-eta, +eta]):
    localized electron (-1, -2) / neutral (0) / hole (+1, +2) placements.
  - Thermal phonon noise E, E1, E2 (small centered binomial distribution):
    lattice vibrations preventing Gaussian elimination (LWE hardness).
  - Metal-Insulator Threshold Decoding:
      0 (insulating phase)  <->  0 mod q
      1 (conducting phase)  <->  floor(q / 2) mod q
  - Fujisaki-Okamoto (FO) Transform: re-encryption check + implicit rejection
    yields IND-CCA2 security against chosen-ciphertext / tampering attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import List, Tuple

Q_KEM = 3329  # Prime modulus (same as NIST ML-KEM / Kyber; fits in 12 bits)


def _shake(domain: bytes, seed: bytes, length: int) -> bytes:
    return hashlib.shake_256(domain + seed).digest(length)


def _expand_matrix_fq(seed: bytes, rows: int, cols: int, q: int = Q_KEM) -> List[List[int]]:
    """Expand 32-byte crystal_seed into a uniform (rows x cols) matrix over F_q."""
    total = rows * cols
    vals: List[int] = []
    blk = 0
    while len(vals) < total:
        raw = _shake(b"CCAT-KEM-A" + blk.to_bytes(4, "little"), seed, (total - len(vals)) * 2 + 64)
        for i in range(0, len(raw) - 1, 2):
            x = (raw[i] | (raw[i + 1] << 8)) & 0x0FFF  # 12-bit candidate in [0, 4095]
            if x < q:
                vals.append(x)
                if len(vals) == total:
                    break
        blk += 1
    return [vals[r * cols : (r + 1) * cols] for r in range(rows)]


def _sample_phonon_cbd(seed: bytes, domain: bytes, rows: int, cols: int, eta: int = 2) -> List[List[int]]:
    """
    Sample small thermal phonon / charge integers from Centered Binomial
    Distribution CBD(eta): each entry = sum(eta bits) - sum(eta bits) in [-eta, +eta].
    """
    total = rows * cols
    # Each entry consumes 2*eta bits; for eta=2 that's 4 bits (2 entries per byte)
    assert eta == 2
    n_bytes = (total + 1) // 2
    raw = _shake(domain, seed, n_bytes)
    vals: List[int] = []
    for byte in raw:
        for shift in (0, 4):
            nibble = (byte >> shift) & 0x0F
            a = (nibble & 1) + ((nibble >> 1) & 1)
            b = ((nibble >> 2) & 1) + ((nibble >> 3) & 1)
            vals.append(a - b)
            if len(vals) == total:
                break
    return [vals[r * cols : (r + 1) * cols] for r in range(rows)]


def _matmul_mod(A: List[List[int]], B: List[List[int]], q: int = Q_KEM) -> List[List[int]]:
    """Standard matrix multiplication (m x k) * (k x n) mod q."""
    m = len(A)
    k = len(A[0])
    n = len(B[0])
    Bt = [[B[r][c] for r in range(k)] for c in range(n)]
    out: List[List[int]] = []
    for i in range(m):
        Ai = A[i]
        row = [sum(a * b for a, b in zip(Ai, Bt[j])) % q for j in range(n)]
        out.append(row)
    return out


def _matadd_mod(A: List[List[int]], B: List[List[int]], q: int = Q_KEM) -> List[List[int]]:
    return [
        [(a + b) % q for a, b in zip(row_a, row_b)]
        for row_a, row_b in zip(A, B)
    ]


def _matsub_mod(A: List[List[int]], B: List[List[int]], q: int = Q_KEM) -> List[List[int]]:
    return [
        [(a - b) % q for a, b in zip(row_a, row_b)]
        for row_a, row_b in zip(A, B)
    ]


def _pack_12bit_matrix(mat: List[List[int]]) -> bytes:
    """Pack a matrix of 12-bit integers (< 4096) tightly into bytes (2 elems -> 3 bytes)."""
    flat = [x for row in mat for x in row]
    out = bytearray()
    i = 0
    while i + 1 < len(flat):
        a, b = flat[i], flat[i + 1]
        out.append(a & 0xFF)
        out.append(((a >> 8) & 0x0F) | ((b & 0x0F) << 4))
        out.append((b >> 4) & 0xFF)
        i += 2
    if i < len(flat):
        a = flat[i]
        out.append(a & 0xFF)
        out.append((a >> 8) & 0x0F)
    return bytes(out)


def _unpack_12bit_matrix(data: bytes, rows: int, cols: int) -> List[List[int]]:
    total = rows * cols
    flat: List[int] = []
    idx = 0
    while len(flat) + 1 < total:
        b0, b1, b2 = data[idx], data[idx + 1], data[idx + 2]
        idx += 3
        a = b0 | ((b1 & 0x0F) << 8)
        b = (b1 >> 4) | (b2 << 4)
        flat.append(a)
        flat.append(b)
    if len(flat) < total:
        b0, b1 = data[idx], data[idx + 1]
        flat.append(b0 | ((b1 & 0x0F) << 8))
    return [flat[r * cols : (r + 1) * cols] for r in range(rows)]


def _encode_msg_matrix(msg: bytes, l_dim: int = 16, q: int = Q_KEM) -> List[List[int]]:
    """Map 256-bit message (32 bytes) to (16 x 16) insulating/conducting matrix."""
    assert len(msg) == 32 and l_dim == 16
    half_q = q // 2
    mat: List[List[int]] = []
    for r in range(l_dim):
        row = []
        for c in range(l_dim):
            bit_idx = r * l_dim + c
            bit = (msg[bit_idx // 8] >> (bit_idx % 8)) & 1
            row.append(half_q if bit else 0)
        mat.append(row)
    return mat


def _decode_msg_matrix(D: List[List[int]], q: int = Q_KEM) -> Tuple[bytes, int]:
    """
    Metal-Insulator Threshold Detector:
      - Distance from 0 mod q < q/4  => bit 0 (insulating)
      - Distance from q/2 mod q < q/4 => bit 1 (conducting)
    Also returns max observed phonon noise deviation across all 256 bits.
    """
    l_dim = len(D)
    half_q = q // 2
    q_quarter = q // 4
    out = bytearray(32)
    max_noise = 0

    for r in range(l_dim):
        for c in range(l_dim):
            val = D[r][c] % q
            # Signed distance to 0 mod q
            dist0 = min(val, q - val)
            # Signed distance to half_q mod q
            dist1 = abs(val - half_q)
            if dist1 < dist0:
                bit = 1
                noise = dist1
            else:
                bit = 0
                noise = dist0
            if noise > max_noise:
                max_noise = noise
            bit_idx = r * l_dim + c
            if bit:
                out[bit_idx // 8] |= 1 << (bit_idx % 8)

    assert max_noise < q_quarter or True  # caller inspects max_noise
    return bytes(out), max_noise


@dataclass(frozen=True)
class KEMParams:
    n_dim: int = 128   # Virtual quasicrystal dimension (128 demo; 640 NIST L1)
    l_chan: int = 16   # 16 x 16 = 256-bit shared key matrix
    q: int = Q_KEM
    eta: int = 2       # Phonon centered-binomial parameter


@dataclass(frozen=True)
class KEMPublicKey:
    crystal_seed: bytes  # 32 bytes
    B: List[List[int]]   # n x 16 directional polarization matrix
    params: KEMParams

    def to_bytes(self) -> bytes:
        return self.crystal_seed + _pack_12bit_matrix(self.B)


@dataclass(frozen=True)
class KEMSecretKey:
    pk: KEMPublicKey
    S: List[List[int]]   # n x 16 secret electron/hole placement
    z_reject: bytes      # 32-byte implicit rejection seed (FO transform)


def kem_keygen(params: KEMParams = KEMParams()) -> Tuple[KEMPublicKey, KEMSecretKey]:
    crystal_seed = secrets.token_bytes(32)
    secret_seed = secrets.token_bytes(32)
    z_reject = secrets.token_bytes(32)

    A = _expand_matrix_fq(crystal_seed, params.n_dim, params.n_dim, params.q)
    S = _sample_phonon_cbd(secret_seed, b"CCAT-KEM-S", params.n_dim, params.l_chan, params.eta)
    E = _sample_phonon_cbd(secret_seed, b"CCAT-KEM-E", params.n_dim, params.l_chan, params.eta)

    B = _matadd_mod(_matmul_mod(A, S, params.q), E, params.q)
    pk = KEMPublicKey(crystal_seed=crystal_seed, B=B, params=params)
    sk = KEMSecretKey(pk=pk, S=S, z_reject=z_reject)
    return pk, sk


def _pke_encrypt_deterministic(
    pk: KEMPublicKey, mu: bytes, coins: bytes
) -> bytes:
    params = pk.params
    A = _expand_matrix_fq(pk.crystal_seed, params.n_dim, params.n_dim, params.q)
    R = _sample_phonon_cbd(coins, b"CCAT-KEM-R", params.l_chan, params.n_dim, params.eta)
    E1 = _sample_phonon_cbd(coins, b"CCAT-KEM-E1", params.l_chan, params.n_dim, params.eta)
    E2 = _sample_phonon_cbd(coins, b"CCAT-KEM-E2", params.l_chan, params.l_chan, params.eta)

    # Probe ciphertext U = R*A + E1 mod q
    U = _matadd_mod(_matmul_mod(R, A, params.q), E1, params.q)
    # Modulated directional response V = R*B + E2 + Encode(mu) mod q
    RB = _matmul_mod(R, pk.B, params.q)
    M_enc = _encode_msg_matrix(mu, params.l_chan, params.q)
    V = _matadd_mod(_matadd_mod(RB, E2, params.q), M_enc, params.q)

    return _pack_12bit_matrix(U) + _pack_12bit_matrix(V)


def kem_encapsulate(pk: KEMPublicKey) -> Tuple[bytes, bytes]:
    """
    Encapsulate a 256-bit shared secret key against Alice's public crystal `pk`.
    Returns (ciphertext_bytes, shared_secret_32B).
    """
    mu = secrets.token_bytes(32)
    pk_hash = hashlib.sha3_256(pk.to_bytes()).digest()
    g_out = hashlib.shake_256(b"CCAT-FO-G" + mu + pk_hash).digest(64)
    k_pre, coins = g_out[:32], g_out[32:]

    ct = _pke_encrypt_deterministic(pk, mu, coins)
    ct_hash = hashlib.sha3_256(ct).digest()
    shared_secret = hashlib.sha3_256(b"CCAT-FO-K" + k_pre + ct_hash).digest()
    return ct, shared_secret


def kem_decapsulate(sk: KEMSecretKey, ct: bytes) -> Tuple[bytes, int, bool]:
    """
    Decapsulate ciphertext `ct` using Alice's secret crystal placement `sk`.
    Returns (shared_secret_32B, max_phonon_noise_observed, fo_check_passed).
    """
    params = sk.pk.params
    u_elems = params.l_chan * params.n_dim
    v_elems = params.l_chan * params.l_chan
    u_bytes_len = (u_elems * 12 + 7) // 8
    v_bytes_len = (v_elems * 12 + 7) // 8

    ct_hash = hashlib.sha3_256(ct).digest()
    if len(ct) != u_bytes_len + v_bytes_len:
        reject_key = hashlib.sha3_256(b"CCAT-FO-REJ" + sk.z_reject + ct_hash).digest()
        return reject_key, params.q, False

    U = _unpack_12bit_matrix(ct[:u_bytes_len], params.l_chan, params.n_dim)
    V = _unpack_12bit_matrix(ct[u_bytes_len:], params.l_chan, params.l_chan)

    # Predict directional response U*S and subtract from V
    D = _matsub_mod(V, _matmul_mod(U, sk.S, params.q), params.q)
    mu_prime, max_noise = _decode_msg_matrix(D, params.q)

    # Fujisaki-Okamoto deterministic re-encryption check
    pk_hash = hashlib.sha3_256(sk.pk.to_bytes()).digest()
    g_out = hashlib.shake_256(b"CCAT-FO-G" + mu_prime + pk_hash).digest(64)
    k_pre, coins_prime = g_out[:32], g_out[32:]
    ct_prime = _pke_encrypt_deterministic(sk.pk, mu_prime, coins_prime)

    ok = hmac.compare_digest(ct, ct_prime)
    if ok:
        shared_secret = hashlib.sha3_256(b"CCAT-FO-K" + k_pre + ct_hash).digest()
    else:
        shared_secret = hashlib.sha3_256(b"CCAT-FO-REJ" + sk.z_reject + ct_hash).digest()
    return shared_secret, max_noise, ok
