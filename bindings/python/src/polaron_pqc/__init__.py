"""Native C99 + x86_64 SIMD Python bindings for Polaron post-quantum signatures."""

from __future__ import annotations

import os
from typing import Callable, Optional, Tuple

from . import _polaron

__version__ = "0.2.0"

BytesLike = bytes | bytearray | memoryview


class _PolaronScheme:
    """High-level misuse-resistant interface for a single Polaron parameter set."""

    name: str
    SK_BYTES: int
    PK_BYTES: int
    SIG_BYTES: int

    def __init__(
        self,
        name: str,
        sk_bytes: int,
        pk_bytes: int,
        sig_bytes: int,
        keygen_fn: Callable[[BytesLike], Tuple[bytes, bytes]],
        sign_fn: Callable[[BytesLike, BytesLike, BytesLike], bytes],
        verify_fn: Callable[[BytesLike, BytesLike, BytesLike], bool],
    ) -> None:
        self.name = name
        self.SK_BYTES = sk_bytes
        self.PK_BYTES = pk_bytes
        self.SIG_BYTES = sig_bytes
        self._keygen_fn = keygen_fn
        self._sign_fn = sign_fn
        self._verify_fn = verify_fn

    def keygen(self, seed: Optional[BytesLike] = None) -> Tuple[bytes, bytes]:
        """Generate `(pk, sk)`. Uses `os.urandom(32)` if `seed` is omitted."""
        if seed is None:
            seed = os.urandom(self.SK_BYTES)
        return self._keygen_fn(seed)

    def sign(
        self,
        sk: BytesLike,
        msg: BytesLike,
        *,
        opt_rand: Optional[BytesLike] = None,
        deterministic: bool = False,
    ) -> bytes:
        """Sign `msg` with `sk`. Defaults to hedged signing via `os.urandom(32)`."""
        if opt_rand is not None and deterministic:
            raise ValueError("Cannot specify both opt_rand and deterministic=True")
        if deterministic:
            rand_bytes: BytesLike = b"\x00" * 32
        elif opt_rand is None:
            rand_bytes = os.urandom(32)
        else:
            rand_bytes = opt_rand
        return self._sign_fn(sk, msg, rand_bytes)

    def verify(self, pk: BytesLike, msg: BytesLike, sig: BytesLike) -> bool:
        """Verify `sig` over `msg` against `pk`. Returns True iff valid."""
        return bool(self._verify_fn(pk, msg, sig))

    def __repr__(self) -> str:
        return (
            f"<PolaronScheme {self.name} "
            f"(SK={self.SK_BYTES}B, PK={self.PK_BYTES}B, SIG={self.SIG_BYTES}B)>"
        )


Polaron128f = _PolaronScheme(
    "Polaron-128f",
    _polaron.POLARON128F_SK_BYTES,
    _polaron.POLARON128F_PK_BYTES,
    _polaron.POLARON128F_SIG_BYTES,
    _polaron.polaron128f_keygen_seed,
    _polaron.polaron128f_sign_hedged,
    _polaron.polaron128f_verify,
)

Polaron128s = _PolaronScheme(
    "Polaron-128s",
    _polaron.POLARON128S_SK_BYTES,
    _polaron.POLARON128S_PK_BYTES,
    _polaron.POLARON128S_SIG_BYTES,
    _polaron.polaron128s_keygen_seed,
    _polaron.polaron128s_sign_hedged,
    _polaron.polaron128s_verify,
)

Hybrid128f = _PolaronScheme(
    "Ed25519+Polaron-128f",
    _polaron.HYBRID128F_SK_BYTES,
    _polaron.HYBRID128F_PK_BYTES,
    _polaron.HYBRID128F_SIG_BYTES,
    _polaron.hybrid128f_keygen_seed,
    _polaron.hybrid128f_sign_hedged,
    _polaron.hybrid128f_verify,
)

Hybrid128s = _PolaronScheme(
    "Ed25519+Polaron-128s",
    _polaron.HYBRID128S_SK_BYTES,
    _polaron.HYBRID128S_PK_BYTES,
    _polaron.HYBRID128S_SIG_BYTES,
    _polaron.hybrid128s_keygen_seed,
    _polaron.hybrid128s_sign_hedged,
    _polaron.hybrid128s_verify,
)

# Default recommended profile: Ed25519 + Polaron-128s Hybrid Composite
keygen = Hybrid128s.keygen
sign = Hybrid128s.sign
verify = Hybrid128s.verify

__all__ = [
    "__version__",
    "Polaron128f",
    "Polaron128s",
    "Hybrid128f",
    "Hybrid128s",
    "keygen",
    "sign",
    "verify",
]
