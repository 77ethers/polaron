//! Raw `#![no_std]` FFI bindings to `libpolaron` (`c/include/polaron.h`).
//!
//! All algorithms execute in constant time with zero heap allocations and
//! zero external C library dependencies.

#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_void};

/* =========================================================================
 * Polaron-128f (F_251 / F_{251^17}, pure FIPS-202)
 * ========================================================================= */

pub const POLARON128F_SK_BYTES: usize = 32;
pub const POLARON128F_PK_BYTES: usize = 88;
pub const POLARON128F_SIG_BYTES: usize = 4363;

/* =========================================================================
 * Polaron-128s (Pauli F_2 / GF(2^136), FIPS-202 + AES-128 PRG)
 * ========================================================================= */

pub const POLARON128S_SK_BYTES: usize = 32;
pub const POLARON128S_PK_BYTES: usize = 64;
pub const POLARON128S_SIG_BYTES: usize = 3955;

/* =========================================================================
 * Hybrid Composites: Ed25519 (RFC 8032) + Polaron-128f / Polaron-128s
 * ========================================================================= */

pub const POLARON_HYBRID_128F_SK_BYTES: usize = 32;
pub const POLARON_HYBRID_128F_PK_BYTES: usize = 120;
pub const POLARON_HYBRID_128F_SIG_BYTES: usize = 4427;

pub const POLARON_HYBRID_128S_SK_BYTES: usize = 32;
pub const POLARON_HYBRID_128S_PK_BYTES: usize = 96;
pub const POLARON_HYBRID_128S_SIG_BYTES: usize = 4019;

extern "C" {
    pub fn polaron128f_keygen_seed(pk: *mut u8, sk_seed: *mut u8, seed: *const u8) -> c_int;

    pub fn polaron128f_sign_hedged(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk_seed: *const u8,
        opt_rand: *const u8,
    ) -> c_int;

    pub fn polaron128f_verify(
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        pk: *const u8,
    ) -> c_int;

    pub fn polaron128s_keygen_seed(pk: *mut u8, sk_seed: *mut u8, seed: *const u8) -> c_int;

    pub fn polaron128s_sign_hedged(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk_seed: *const u8,
        opt_rand: *const u8,
    ) -> c_int;

    pub fn polaron128s_verify(
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        pk: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128f_keygen_seed(
        pk: *mut u8,
        sk_seed: *mut u8,
        seed: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128f_sign_hedged(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk_seed: *const u8,
        opt_rand: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128f_verify(
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        pk: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128s_keygen_seed(
        pk: *mut u8,
        sk_seed: *mut u8,
        seed: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128s_sign_hedged(
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        sk_seed: *const u8,
        opt_rand: *const u8,
    ) -> c_int;

    pub fn polaron_hybrid_128s_verify(
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        pk: *const u8,
    ) -> c_int;

    pub fn polaron_zeroize(ptr: *mut c_void, len: usize);
}
