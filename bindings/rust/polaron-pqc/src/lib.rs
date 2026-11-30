//! Constant-time `#![no_std]` Rust bindings for **Polaron** post-quantum signatures.
//!
//! Wraps the verified zero-dependency C99 + x86_64 SIMD `libpolaron` core with
//! automatic secret-key zeroization on drop and optional RustCrypto `signature`
//! crate trait implementations.
//!
//! # Profiles
//! - [`hybrid128s`] (**Recommended**): `Ed25519 + Polaron-128s` (`32 B` SK, `96 B` PK, `4,019 B` Sig)
//! - [`hybrid128f`]: `Ed25519 + Polaron-128f` (`32 B` SK, `120 B` PK, `4,427 B` Sig)
//! - [`polaron128s`]: Standalone `Polaron-128s` (`32 B` SK, `64 B` PK, `3,955 B` Sig)
//! - [`polaron128f`]: Standalone `Polaron-128f` (`32 B` SK, `88 B` PK, `4,363 B` Sig)

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

#[macro_use]
mod scheme;

/// Error returned by Polaron key parsing, signing, or verification routines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input byte slice had an unexpected length.
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },
    /// Signature verification failed (invalid or tampered signature / key / message).
    InvalidSignature,
    /// Unexpected internal error returned by the C99 core.
    InternalError,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Error::InvalidLength { expected, actual } => {
                write!(f, "invalid length: expected {expected} bytes, got {actual}")
            }
            Error::InvalidSignature => f.write_str("polaron signature verification failed"),
            Error::InternalError => f.write_str("polaron internal error"),
        }
    }
}

impl core::error::Error for Error {}

/// Zero-dependency core traits shared by all four Polaron parameter sets.
pub mod traits {
    use super::Error;

    /// Hedged and deterministic signing interface.
    pub trait PolaronSigner {
        /// Associated verifying key type.
        type VerifyingKey;
        /// Associated fixed-size signature type.
        type Signature;

        /// Derive the public verifying key corresponding to this signing key.
        fn verifying_key(&self) -> Self::VerifyingKey;

        /// Sign `msg` using 32 bytes of caller-supplied hedging randomness `opt_rand`.
        fn sign_hedged(&self, msg: &[u8], opt_rand: &[u8; 32]) -> Self::Signature;

        /// Sign `msg` deterministically (`opt_rand = [0u8; 32]`; suitable for KATs).
        fn sign_deterministic(&self, msg: &[u8]) -> Self::Signature {
            self.sign_hedged(msg, &[0u8; 32])
        }
    }

    /// Signature verification interface.
    pub trait PolaronVerifier<S> {
        /// Verify `signature` over `msg`. Returns `Ok(())` iff valid.
        fn verify(&self, msg: &[u8], signature: &S) -> Result<(), Error>;
    }
}

/// Explicitly zeroize a mutable byte slice using the C99 volatile-barrier routine.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf` is a valid mutable byte slice of length `buf.len()`.
        unsafe {
            polaron_sys::polaron_zeroize(buf.as_mut_ptr().cast(), buf.len());
        }
    }
}

define_polaron_scheme!(
    /// Standalone **Polaron-128f** ($\mathbb{F}_{251} / \mathbb{F}_{251^{17}}$, pure FIPS-202).
    ///
    /// Sizes: `32 B` secret seed, `88 B` public key, `4,363 B` signature.
    polaron128f,
    "Polaron-128f",
    polaron_sys::POLARON128F_SK_BYTES,
    polaron_sys::POLARON128F_PK_BYTES,
    polaron_sys::POLARON128F_SIG_BYTES,
    polaron_sys::polaron128f_keygen_seed,
    polaron_sys::polaron128f_sign_hedged,
    polaron_sys::polaron128f_verify
);

define_polaron_scheme!(
    /// Standalone **Polaron-128s** (Pauli $\mathbb{F}_2$ / $\text{GF}(2^{136})$, FIPS-202 + AES-128 PRG).
    ///
    /// Sizes: `32 B` secret seed, `64 B` public key, `3,955 B` signature.
    polaron128s,
    "Polaron-128s",
    polaron_sys::POLARON128S_SK_BYTES,
    polaron_sys::POLARON128S_PK_BYTES,
    polaron_sys::POLARON128S_SIG_BYTES,
    polaron_sys::polaron128s_keygen_seed,
    polaron_sys::polaron128s_sign_hedged,
    polaron_sys::polaron128s_verify
);

define_polaron_scheme!(
    /// **Ed25519 + Polaron-128f** non-separable PK-bound Hybrid Composite.
    ///
    /// Sizes: `32 B` master seed, `120 B` public key, `4,427 B` signature.
    hybrid128f,
    "Ed25519+Polaron-128f",
    polaron_sys::POLARON_HYBRID_128F_SK_BYTES,
    polaron_sys::POLARON_HYBRID_128F_PK_BYTES,
    polaron_sys::POLARON_HYBRID_128F_SIG_BYTES,
    polaron_sys::polaron_hybrid_128f_keygen_seed,
    polaron_sys::polaron_hybrid_128f_sign_hedged,
    polaron_sys::polaron_hybrid_128f_verify
);

define_polaron_scheme!(
    /// **Ed25519 + Polaron-128s** non-separable PK-bound Hybrid Composite (**Recommended**).
    ///
    /// Sizes: `32 B` master seed, `96 B` public key, `4,019 B` signature.
    hybrid128s,
    "Ed25519+Polaron-128s",
    polaron_sys::POLARON_HYBRID_128S_SK_BYTES,
    polaron_sys::POLARON_HYBRID_128S_PK_BYTES,
    polaron_sys::POLARON_HYBRID_128S_SIG_BYTES,
    polaron_sys::polaron_hybrid_128s_keygen_seed,
    polaron_sys::polaron_hybrid_128s_sign_hedged,
    polaron_sys::polaron_hybrid_128s_verify
);

pub use traits::{PolaronSigner, PolaronVerifier};
