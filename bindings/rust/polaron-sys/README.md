# `polaron-sys`

Zero-dependency `#![no_std]` low-level FFI bindings compiling the constant-time C99 + x86_64 SIMD `libpolaron` core directly from vendored sources (`vendor/c/`).

For an ergonomic, type-safe Rust API with automatic secret zeroization on `Drop` and optional RustCrypto `signature` traits, use [`polaron-pqc`](https://github.com/77ethers/polaron).
