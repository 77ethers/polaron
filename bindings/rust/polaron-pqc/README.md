# `polaron-pqc`

Constant-time `#![no_std]` Rust bindings for **Polaron** post-quantum signatures (`Polaron-128f`, `Polaron-128s`, and built-in non-separable `Ed25519 + Polaron` hybrid composites).

## Example

```rust
use polaron_pqc::hybrid128s::{SigningKey, Signature};

let seed = [0x42u8; 32]; // replace with 32 bytes from OS CSPRNG
let (sk, pk) = SigningKey::keypair_from_seed(seed);
let sig: Signature = sk.sign_hedged(b"post-quantum rust", &[0x99u8; 32]);
assert!(pk.verify(b"post-quantum rust", &sig).is_ok());
```

Enable `--features signature,rand_core` for RustCrypto `signature::{Signer, RandomizedSigner, Verifier, Keypair, SignatureEncoding}` trait implementations.
