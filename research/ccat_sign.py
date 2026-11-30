"""
CCAT-Sign: Post-Quantum Digital Signatures via Zero-Knowledge Proof of
Electron Placement in an Anisotropic Coulomb-Polaron Crystal.

Protocol:
  5-pass Sakumoto-Shirai-Hiwatari (SSH) Zero-Knowledge Identification scheme
  applied to the CCAT directional conductivity operator G(s) = v over F_251,
  compiled into a non-interactive signature via Fiat-Shamir (SHAKE256/SHA3-256)
  with seed compression for b=0 rounds.

Physical intuition:
  To prove you know where the electrons sit (`s`) that produce a crystal's
  public directional conductivity profile (`v = G(s)`) WITHOUT revealing their
  locations, each round splits `s` into two random virtual charge clouds
  (s = r0 + r1). Because of pairwise Coulomb coupling, the total conductivity
  obeys G(r0 + r1) = G(r0) + G(r1) + B(r0, r1). The signer commits to both
  clouds and the masked cross-Coulomb term, then reveals only ONE cloud per
  round under Fiat-Shamir challenges.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import List, Tuple

from ccat_core import (
    Q,
    CrystalEngine,
    CrystalParams,
    sample_fq_stream,
    vec_add,
    vec_scale,
    vec_sub,
)


@dataclass(frozen=True)
class CCATPublicKey:
    crystal_seed: bytes  # 32 bytes: defines the disordered crystal
    v: List[int]         # m bytes: measured directional conductivity profile G(s)
    params: CrystalParams

    def to_bytes(self) -> bytes:
        return self.crystal_seed + bytes(self.v)


@dataclass(frozen=True)
class CCATSecretKey:
    crystal_seed: bytes  # 32 bytes
    s: List[int]         # N bytes: secret electron/charge configuration
    v: List[int]         # m bytes: cached public directional conductivity
    params: CrystalParams

    def public_key(self) -> CCATPublicKey:
        return CCATPublicKey(self.crystal_seed, list(self.v), self.params)


def _h256(*parts: bytes) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.digest()


def _expand_share0(seed0: bytes, n: int, m: int, q: int = Q) -> Tuple[List[int], List[int], List[int]]:
    vals = sample_fq_stream(seed0, b"CCAT-SHARE0", 2 * n + m, q)
    r0 = vals[0:n]
    t0 = vals[n : 2 * n]
    e0 = vals[2 * n : 2 * n + m]
    return r0, t0, e0


def _derive_challenges_1(
    h_com: bytes, msg_hash: bytes, pk_bytes: bytes, rounds: int, q: int = Q
) -> List[int]:
    return sample_fq_stream(
        h_com + msg_hash + pk_bytes, b"CCAT-CHAL1", rounds, q
    )


def _derive_challenges_2(
    h_com: bytes, h_resp1: bytes, msg_hash: bytes, pk_bytes: bytes, rounds: int
) -> List[int]:
    n_bytes = (rounds + 7) // 8
    raw = hashlib.shake_256(
        b"CCAT-CHAL2" + h_com + h_resp1 + msg_hash + pk_bytes
    ).digest(n_bytes)
    return [(raw[i // 8] >> (i % 8)) & 1 for i in range(rounds)]


def keygen(params: CrystalParams) -> Tuple[CCATPublicKey, CCATSecretKey]:
    """Generate a CCAT keypair: random crystal seed + secret electron placement."""
    crystal_seed = secrets.token_bytes(32)
    crystal = CrystalEngine(crystal_seed, params)

    # Uniform secret charge configuration s in F_q^N
    s_seed = secrets.token_bytes(32)
    s = sample_fq_stream(s_seed, b"CCAT-SECRET-S", params.n_sites, params.q)

    # Evaluate directional conductivity across all m crystallographic probe axes
    v = crystal.conductivity(s)

    sk = CCATSecretKey(crystal_seed=crystal_seed, s=s, v=v, params=params)
    pk = sk.public_key()
    return pk, sk


def sign(sk: CCATSecretKey, message: bytes, rounds: int = 128) -> bytes:
    """
    Create a compact serialized post-quantum CCAT-Sign signature over `message`.
    """
    params = sk.params
    n, m, q = params.n_sites, params.m_dirs, params.q
    crystal = CrystalEngine(sk.crystal_seed, params)
    pk_bytes = sk.public_key().to_bytes()
    msg_hash = _h256(b"CCAT-MSG", message)
    sig_salt = secrets.token_bytes(32)

    # Round storage
    seed0_list: List[bytes] = []
    salt1_list: List[bytes] = []
    r0_list: List[List[int]] = []
    t0_list: List[List[int]] = []
    e0_list: List[List[int]] = []
    r1_list: List[List[int]] = []
    c0_list: List[bytes] = []
    c1_list: List[bytes] = []

    # --- Pass 1: Commit to two virtual charge-cloud splits per round ---
    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    for i in range(rounds):
        seed0 = secrets.token_bytes(16)
        salt1 = secrets.token_bytes(16)
        r0, t0, e0 = _expand_share0(seed0, n, m, q)
        r1 = vec_sub(sk.s, r0, q)

        # Cross-Coulomb interaction between mask t0 and charge cloud r1
        b_t0_r1 = crystal.polar_interaction(t0, r1)
        z = vec_add(b_t0_r1, e0, q)

        idx_bytes = i.to_bytes(2, "little")
        c0 = _h256(b"C0", sig_salt, idx_bytes, bytes(r0), bytes(t0), bytes(e0))
        c1 = _h256(b"C1", sig_salt, idx_bytes, salt1, bytes(r1), bytes(z))

        h_com_hasher.update(c0)
        h_com_hasher.update(c1)

        seed0_list.append(seed0)
        salt1_list.append(salt1)
        r0_list.append(r0)
        t0_list.append(t0)
        e0_list.append(e0)
        r1_list.append(r1)
        c0_list.append(c0)
        c1_list.append(c1)

    h_com = h_com_hasher.digest()

    # --- Pass 2: Fiat-Shamir Challenge 1 (field scalars alpha_i in F_q) ---
    alphas = _derive_challenges_1(h_com, msg_hash, pk_bytes, rounds, q)

    # --- Pass 3: Masked responses (t1_i, e1_i) ---
    t1_list: List[List[int]] = []
    e1_list: List[List[int]] = []
    h_resp1_hasher = hashlib.sha3_256()
    h_resp1_hasher.update(b"CCAT-HRESP1")
    h_resp1_hasher.update(h_com)

    for i in range(rounds):
        alpha = alphas[i]
        gr0 = crystal.conductivity(r0_list[i])
        t1 = vec_sub(vec_scale(alpha, r0_list[i], q), t0_list[i], q)
        e1 = vec_sub(vec_scale(alpha, gr0, q), e0_list[i], q)

        h_resp1_hasher.update(bytes(t1))
        h_resp1_hasher.update(bytes(e1))

        t1_list.append(t1)
        e1_list.append(e1)

    h_resp1 = h_resp1_hasher.digest()

    # --- Pass 4: Fiat-Shamir Challenge 2 (bits b_i in {0, 1}) ---
    bits = _derive_challenges_2(h_com, h_resp1, msg_hash, pk_bytes, rounds)

    # --- Pass 5: Open only one virtual charge cloud per round ---
    out = bytearray()
    out.extend(sig_salt)  # 32 bytes
    out.extend(h_com)     # 32 bytes
    out.extend(h_resp1)   # 32 bytes

    for i in range(rounds):
        if bits[i] == 0:
            # Compressed opening: 16B seed0 + 32B c1 = 48 bytes
            out.extend(seed0_list[i])
            out.extend(c1_list[i])
        else:
            # Explicit opening of share 1: 32B c0 + 16B salt1 + N r1 + N t1 + m e1
            out.extend(c0_list[i])
            out.extend(salt1_list[i])
            out.extend(bytes(r1_list[i]))
            out.extend(bytes(t1_list[i]))
            out.extend(bytes(e1_list[i]))

    return bytes(out)


def verify(pk: CCATPublicKey, message: bytes, signature: bytes, rounds: int = 128) -> bool:
    """
    Verify a serialized CCAT-Sign signature against `pk` and `message`.
    Returns True iff all rounds reconstruct exact matching commitments and responses.
    """
    if len(signature) < 96:
        return False

    params = pk.params
    n, m, q = params.n_sites, params.m_dirs, params.q
    if len(pk.v) != m or any(x >= q for x in pk.v):
        return False

    sig_salt = signature[0:32]
    h_com = signature[32:64]
    h_resp1 = signature[64:96]

    pk_bytes = pk.to_bytes()
    msg_hash = _h256(b"CCAT-MSG", message)

    alphas = _derive_challenges_1(h_com, msg_hash, pk_bytes, rounds, q)
    bits = _derive_challenges_2(h_com, h_resp1, msg_hash, pk_bytes, rounds)

    # Check exact expected byte length before parsing
    expected_len = 96
    for b in bits:
        expected_len += 48 if b == 0 else (48 + 2 * n + m)
    if len(signature) != expected_len:
        return False

    crystal = CrystalEngine(pk.crystal_seed, params)

    h_com_hasher = hashlib.sha3_256()
    h_com_hasher.update(b"CCAT-HCOM")
    h_com_hasher.update(sig_salt)
    h_com_hasher.update(pk_bytes)
    h_com_hasher.update(msg_hash)

    h_resp1_hasher = hashlib.sha3_256()
    h_resp1_hasher.update(b"CCAT-HRESP1")
    h_resp1_hasher.update(h_com)

    offset = 96
    for i in range(rounds):
        alpha = alphas[i]
        idx_bytes = i.to_bytes(2, "little")

        if bits[i] == 0:
            seed0 = signature[offset : offset + 16]
            c1 = signature[offset + 16 : offset + 48]
            offset += 48

            r0, t0, e0 = _expand_share0(seed0, n, m, q)
            c0 = _h256(b"C0", sig_salt, idx_bytes, bytes(r0), bytes(t0), bytes(e0))

            gr0 = crystal.conductivity(r0)
            t1 = vec_sub(vec_scale(alpha, r0, q), t0, q)
            e1 = vec_sub(vec_scale(alpha, gr0, q), e0, q)
        else:
            c0 = signature[offset : offset + 32]
            salt1 = signature[offset + 32 : offset + 48]
            offset += 48

            r1_raw = signature[offset : offset + n]
            t1_raw = signature[offset + n : offset + 2 * n]
            e1_raw = signature[offset + 2 * n : offset + 2 * n + m]
            offset += 2 * n + m

            # Strict canonical F_q range check (anti-malleability)
            if (
                any(x >= q for x in r1_raw)
                or any(x >= q for x in t1_raw)
                or any(x >= q for x in e1_raw)
            ):
                return False

            r1 = list(r1_raw)
            t1 = list(t1_raw)
            e1 = list(e1_raw)

            # Reconstruct z = alpha*v - alpha*G(r1) - B(t1, r1) - e1 (mod q)
            gr1 = crystal.conductivity(r1)
            b_t1_r1 = crystal.polar_interaction(t1, r1)
            av = vec_scale(alpha, pk.v, q)
            agr1 = vec_scale(alpha, gr1, q)
            z = [
                (av[k] - agr1[k] - b_t1_r1[k] - e1[k]) % q
                for k in range(m)
            ]
            c1 = _h256(b"C1", sig_salt, idx_bytes, salt1, bytes(r1), bytes(z))

        h_com_hasher.update(c0)
        h_com_hasher.update(c1)
        h_resp1_hasher.update(bytes(t1))
        h_resp1_hasher.update(bytes(e1))

    h_com_prime = h_com_hasher.digest()
    h_resp1_prime = h_resp1_hasher.digest()
    return hmac.compare_digest(h_com_prime, h_com) and hmac.compare_digest(
        h_resp1_prime, h_resp1
    )
