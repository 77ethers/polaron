"""
Polaron Hybrid Composite Signatures — Normative Python 3.12 Reference (SPEC.md §5).

Implements:
  - Pure-Python RFC 8032 Ed25519 (strict canonical verification, zero dependencies)
  - Ed25519 + Polaron-128f (SK=32 B, PK=120 B, Sig=4,427 B)
  - Ed25519 + Polaron-128s (SK=32 B, PK=96 B,  Sig=4,019 B)

Non-separable, PK-bound, domain-separated composite design:
  - Master 32-byte seed derives independent Ed25519 and Polaron sub-seeds via SHAKE256.
  - Both component schemes sign:
      msg_digest = SHA3-256("POLARON-HYBRID-MSG" || msg)
      M'         = DOMAIN_LABEL (30 B) || pk_hybrid || msg_digest (32 B)
  - Verification accepts iff BOTH strict RFC 8032 Ed25519 and Polaron verify.
"""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

import polaron_128f
import polaron_128s

# =============================================================================
# Pure-Python RFC 8032 Ed25519 (Strict Canonical Verification)
# =============================================================================

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return None if sign == 1 else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_point_add(
    P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _ED_P
    B = ((Y1 + X1) * (Y2 + X2)) % _ED_P
    C = (2 * T1 * T2 * _ED_D) % _ED_P
    D = (2 * Z1 * Z2) % _ED_P
    E = (B - A) % _ED_P
    F = (D - C) % _ED_P
    G = (D + C) % _ED_P
    H = (B + A) % _ED_P
    return ((E * F) % _ED_P, (G * H) % _ED_P, (F * G) % _ED_P, (E * H) % _ED_P)


def _ed_point_mul(s: int, P: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    Q = _ED_ID
    R = P
    while s > 0:
        if s & 1:
            Q = _ed_point_add(Q, R)
        R = _ed_point_add(R, R)
        s >>= 1
    return Q


def _ed_point_compress(P: Tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P
    zinv = pow(Z, _ED_P - 2, _ED_P)
    x = (X * zinv) % _ED_P
    y = (Y * zinv) % _ED_P
    enc = y | ((x & 1) << 255)
    return enc.to_bytes(32, "little")


def _ed_point_decompress(buf: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(buf) != 32:
        return None
    val = int.from_bytes(buf, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_clamp_scalar(h_lo: bytes) -> int:
    a = bytearray(h_lo)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_keygen_seed(sk_seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from 32-byte seed."""
    assert len(sk_seed) == 32
    h = hashlib.sha512(sk_seed).digest()
    a = _ed_clamp_scalar(h[:32])
    return _ed_point_compress(_ed_point_mul(a, _ED_B))


def ed25519_sign(sk_seed: bytes, msg: bytes) -> bytes:
    """Deterministic RFC 8032 PureEdDSA sign (returns 64-byte R || S)."""
    assert len(sk_seed) == 32
    h = hashlib.sha512(sk_seed).digest()
    a = _ed_clamp_scalar(h[:32])
    prefix = h[32:]
    pk = _ed_point_compress(_ed_point_mul(a, _ED_B))

    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    R = _ed_point_compress(_ed_point_mul(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % _ED_L
    S = (r + k * a) % _ED_L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict RFC 8032 verification: canonical S < L, y < p, !(x == 0 && sign == 1), [S]B == R + [k]A."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _ED_L:
        return False
    A = _ed_point_decompress(pk)
    R = _ed_point_decompress(sig[:32])
    if A is None or R is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _ED_L
    lhs = _ed_point_compress(_ed_point_mul(S, _ED_B))
    rhs = _ed_point_compress(_ed_point_add(R, _ed_point_mul(k, A)))
    return lhs == rhs


# =============================================================================
# Hybrid Composite Parameters & Helpers (SPEC.md §5)
# =============================================================================

HYBRID_MSG_DOM = b"POLARON-HYBRID-MSG"

HYBRID_128F_SK_ED = b"POLARON-HYBRID-ED25519-128F-V1-SK-ED"
HYBRID_128F_SK_PQ = b"POLARON-HYBRID-ED25519-128F-V1-SK-PQ"
HYBRID_128F_DOM = b"POLARON-HYBRID-ED25519-128F-V1"

HYBRID_128F_SK_BYTES = 32
HYBRID_128F_PK_BYTES = 32 + polaron_128f.PK_BYTES    # 120
HYBRID_128F_SIG_BYTES = 64 + polaron_128f.SIG_BYTES  # 4,427

HYBRID_128S_SK_ED = b"POLARON-HYBRID-ED25519-128S-V1-SK-ED"
HYBRID_128S_SK_PQ = b"POLARON-HYBRID-ED25519-128S-V1-SK-PQ"
HYBRID_128S_DOM = b"POLARON-HYBRID-ED25519-128S-V1"

HYBRID_128S_SK_BYTES = 32
HYBRID_128S_PK_BYTES = 32 + polaron_128s.PK_BYTES    # 96
HYBRID_128S_SIG_BYTES = 64 + polaron_128s.SIG_BYTES  # 4,019


def _shake256(data: bytes, out_len: int) -> bytes:
    return hashlib.shake_256(data).digest(out_len)


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _build_mprime(domain: bytes, pk_hybrid: bytes, msg: bytes) -> bytes:
    msg_digest = _sha3_256(HYBRID_MSG_DOM + msg)
    return domain + pk_hybrid + msg_digest


# =============================================================================
# Ed25519 + Polaron-128f Composite
# =============================================================================

def hybrid_128f_keygen_seed(seed: bytes) -> Tuple[bytes, bytes]:
    assert len(seed) == HYBRID_128F_SK_BYTES
    ed_seed = _shake256(HYBRID_128F_SK_ED + seed, 32)
    pq_seed = _shake256(HYBRID_128F_SK_PQ + seed, 32)
    ed_pk = ed25519_keygen_seed(ed_seed)
    pq_pk, _ = polaron_128f.keygen_seed(pq_seed)
    pk = ed_pk + pq_pk
    assert len(pk) == HYBRID_128F_PK_BYTES
    return pk, seed


def hybrid_128f_sign_hedged(sk_seed: bytes, msg: bytes, opt_rand: bytes) -> bytes:
    assert len(sk_seed) == HYBRID_128F_SK_BYTES and len(opt_rand) == 32
    ed_seed = _shake256(HYBRID_128F_SK_ED + sk_seed, 32)
    pq_seed = _shake256(HYBRID_128F_SK_PQ + sk_seed, 32)
    ed_pk = ed25519_keygen_seed(ed_seed)
    pq_pk, _ = polaron_128f.keygen_seed(pq_seed)
    pk = ed_pk + pq_pk

    m_prime = _build_mprime(HYBRID_128F_DOM, pk, msg)
    ed_sig = ed25519_sign(ed_seed, m_prime)
    pq_sig = polaron_128f.sign_hedged(pq_seed, m_prime, opt_rand)
    sig = ed_sig + pq_sig
    assert len(sig) == HYBRID_128F_SIG_BYTES
    return sig


def hybrid_128f_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != HYBRID_128F_PK_BYTES or len(sig) != HYBRID_128F_SIG_BYTES:
        return False
    m_prime = _build_mprime(HYBRID_128F_DOM, pk, msg)
    if not ed25519_verify(pk[:32], m_prime, sig[:64]):
        return False
    return polaron_128f.verify(pk[32:], m_prime, sig[64:])


# =============================================================================
# Ed25519 + Polaron-128s Composite
# =============================================================================

def hybrid_128s_keygen_seed(seed: bytes) -> Tuple[bytes, bytes]:
    assert len(seed) == HYBRID_128S_SK_BYTES
    ed_seed = _shake256(HYBRID_128S_SK_ED + seed, 32)
    pq_seed = _shake256(HYBRID_128S_SK_PQ + seed, 32)
    ed_pk = ed25519_keygen_seed(ed_seed)
    pq_pk, _ = polaron_128s.keygen_seed(pq_seed)
    pk = ed_pk + pq_pk
    assert len(pk) == HYBRID_128S_PK_BYTES
    return pk, seed


def hybrid_128s_sign_hedged(sk_seed: bytes, msg: bytes, opt_rand: bytes) -> bytes:
    assert len(sk_seed) == HYBRID_128S_SK_BYTES and len(opt_rand) == 32
    ed_seed = _shake256(HYBRID_128S_SK_ED + sk_seed, 32)
    pq_seed = _shake256(HYBRID_128S_SK_PQ + sk_seed, 32)
    ed_pk = ed25519_keygen_seed(ed_seed)
    pq_pk, _ = polaron_128s.keygen_seed(pq_seed)
    pk = ed_pk + pq_pk

    m_prime = _build_mprime(HYBRID_128S_DOM, pk, msg)
    ed_sig = ed25519_sign(ed_seed, m_prime)
    pq_sig = polaron_128s.sign_hedged(pq_seed, m_prime, opt_rand)
    sig = ed_sig + pq_sig
    assert len(sig) == HYBRID_128S_SIG_BYTES
    return sig


def hybrid_128s_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != HYBRID_128S_PK_BYTES or len(sig) != HYBRID_128S_SIG_BYTES:
        return False
    m_prime = _build_mprime(HYBRID_128S_DOM, pk, msg)
    if not ed25519_verify(pk[:32], m_prime, sig[:64]):
        return False
    return polaron_128s.verify(pk[32:], m_prime, sig[64:])


def _self_test_rfc8032() -> None:
    """Verify pure-Python Ed25519 against official RFC 8032 Section 7.1 Test Vectors 1-3."""
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for idx, (sk_h, pk_h, msg_h, sig_h) in enumerate(vectors, 1):
        sk = bytes.fromhex(sk_h)
        msg = bytes.fromhex(msg_h)
        pk = ed25519_keygen_seed(sk)
        assert pk.hex() == pk_h, f"RFC 8032 Test {idx} PK mismatch"
        sig = ed25519_sign(sk, msg)
        assert sig.hex() == sig_h, f"RFC 8032 Test {idx} SIG mismatch"
        assert ed25519_verify(pk, msg, sig), f"RFC 8032 Test {idx} verify failed"


if __name__ == "__main__":
    _self_test_rfc8032()
    print("RFC 8032 Ed25519 self-test passed (Tests 1-3)!")
