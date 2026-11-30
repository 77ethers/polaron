macro_rules! define_polaron_scheme {
    (
        $(#[$mod_meta:meta])*
        $mod_name:ident,
        $alg_name:literal,
        $sk_len:path,
        $pk_len:path,
        $sig_len:path,
        $ffi_keygen:path,
        $ffi_sign:path,
        $ffi_verify:path
    ) => {
        $(#[$mod_meta])*
        pub mod $mod_name {
            use core::fmt;
            use crate::traits::{PolaronSigner, PolaronVerifier};
            use crate::{zeroize, Error};

            /// Algorithm identifier string.
            pub const ALGORITHM_NAME: &str = $alg_name;
            /// Secret key seed size in bytes (`32`).
            pub const SK_BYTES: usize = $sk_len;
            /// Public verifying key size in bytes.
            pub const PK_BYTES: usize = $pk_len;
            /// Fixed signature size in bytes.
            pub const SIG_BYTES: usize = $sig_len;

            /// Compact 32-byte signing key seed (automatically zeroized on [`Drop`]).
            pub struct SigningKey {
                seed: [u8; SK_BYTES],
            }

            impl Clone for SigningKey {
                fn clone(&self) -> Self {
                    Self { seed: self.seed }
                }
            }

            impl Drop for SigningKey {
                fn drop(&mut self) {
                    zeroize(&mut self.seed);
                }
            }

            impl fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::SigningKey([REDACTED])", ALGORITHM_NAME)
                }
            }

            /// Public verifying key.
            #[derive(Clone, Copy, PartialEq, Eq, Hash)]
            pub struct VerifyingKey {
                bytes: [u8; PK_BYTES],
            }

            impl fmt::Debug for VerifyingKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::VerifyingKey({} bytes)", ALGORITHM_NAME, PK_BYTES)
                }
            }

            /// Fixed-size signature.
            #[derive(Clone, Copy, PartialEq, Eq)]
            pub struct Signature {
                bytes: [u8; SIG_BYTES],
            }

            impl fmt::Debug for Signature {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "{}::Signature({} bytes)", ALGORITHM_NAME, SIG_BYTES)
                }
            }

            impl SigningKey {
                /// Construct a signing key from a 32-byte cryptographically random seed.
                #[inline]
                pub fn from_seed(seed: [u8; SK_BYTES]) -> Self {
                    Self { seed }
                }

                /// Parse a signing key from a byte slice of length [`SK_BYTES`].
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    if bytes.len() != SK_BYTES {
                        return Err(Error::InvalidLength {
                            expected: SK_BYTES,
                            actual: bytes.len(),
                        });
                    }
                    let mut seed = [0u8; SK_BYTES];
                    seed.copy_from_slice(bytes);
                    Ok(Self { seed })
                }

                /// Export the 32-byte secret seed (caller is responsible for zeroizing).
                #[inline]
                pub fn to_bytes(&self) -> [u8; SK_BYTES] {
                    self.seed
                }

                /// Deterministically derive the corresponding [`VerifyingKey`].
                pub fn verifying_key(&self) -> VerifyingKey {
                    let mut pk = [0u8; PK_BYTES];
                    let mut sk_out = [0u8; SK_BYTES];
                    // SAFETY: Buffer sizes match the C ABI constants exactly.
                    let rc = unsafe {
                        $ffi_keygen(pk.as_mut_ptr(), sk_out.as_mut_ptr(), self.seed.as_ptr())
                    };
                    zeroize(&mut sk_out);
                    debug_assert_eq!(rc, 0);
                    VerifyingKey { bytes: pk }
                }

                /// Generate a `(SigningKey, VerifyingKey)` pair from a 32-byte seed.
                pub fn keypair_from_seed(seed: [u8; SK_BYTES]) -> (Self, VerifyingKey) {
                    let sk = Self::from_seed(seed);
                    let pk = sk.verifying_key();
                    (sk, pk)
                }

                /// Sign `msg` with 32 bytes of hedging randomness `opt_rand`.
                pub fn sign_hedged(&self, msg: &[u8], opt_rand: &[u8; 32]) -> Signature {
                    let mut sig = [0u8; SIG_BYTES];
                    let msg_ptr = if msg.is_empty() {
                        core::ptr::null()
                    } else {
                        msg.as_ptr()
                    };
                    // SAFETY: All output/input buffers match the C ABI lengths; null msg
                    // with msg_len == 0 is explicitly accepted by libpolaron.
                    let rc = unsafe {
                        $ffi_sign(
                            sig.as_mut_ptr(),
                            msg_ptr,
                            msg.len(),
                            self.seed.as_ptr(),
                            opt_rand.as_ptr(),
                        )
                    };
                    debug_assert_eq!(rc, 0);
                    Signature { bytes: sig }
                }

                /// Sign `msg` deterministically (`opt_rand = [0u8; 32]`).
                #[inline]
                pub fn sign_deterministic(&self, msg: &[u8]) -> Signature {
                    self.sign_hedged(msg, &[0u8; 32])
                }
            }

            impl VerifyingKey {
                /// Construct a verifying key from a fixed-size byte array.
                #[inline]
                pub const fn from_array(bytes: [u8; PK_BYTES]) -> Self {
                    Self { bytes }
                }

                /// Parse a verifying key from a byte slice of length [`PK_BYTES`].
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    if bytes.len() != PK_BYTES {
                        return Err(Error::InvalidLength {
                            expected: PK_BYTES,
                            actual: bytes.len(),
                        });
                    }
                    let mut arr = [0u8; PK_BYTES];
                    arr.copy_from_slice(bytes);
                    Ok(Self { bytes: arr })
                }

                /// Borrow the raw public key bytes.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; PK_BYTES] {
                    &self.bytes
                }

                /// Return a copy of the raw public key bytes.
                #[inline]
                pub const fn to_bytes(&self) -> [u8; PK_BYTES] {
                    self.bytes
                }

                /// Verify `signature` over `msg`. Returns `Ok(())` iff valid.
                pub fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
                    let msg_ptr = if msg.is_empty() {
                        core::ptr::null()
                    } else {
                        msg.as_ptr()
                    };
                    // SAFETY: `signature` and `self` have exact C ABI buffer lengths.
                    let rc = unsafe {
                        $ffi_verify(
                            signature.bytes.as_ptr(),
                            msg_ptr,
                            msg.len(),
                            self.bytes.as_ptr(),
                        )
                    };
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(Error::InvalidSignature)
                    }
                }
            }

            impl AsRef<[u8]> for VerifyingKey {
                #[inline]
                fn as_ref(&self) -> &[u8] {
                    &self.bytes
                }
            }

            impl TryFrom<&[u8]> for VerifyingKey {
                type Error = Error;

                #[inline]
                fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                    Self::from_bytes(bytes)
                }
            }

            impl Signature {
                /// Construct a signature from a fixed-size byte array.
                #[inline]
                pub const fn from_array(bytes: [u8; SIG_BYTES]) -> Self {
                    Self { bytes }
                }

                /// Parse a signature from a byte slice of length [`SIG_BYTES`].
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    if bytes.len() != SIG_BYTES {
                        return Err(Error::InvalidLength {
                            expected: SIG_BYTES,
                            actual: bytes.len(),
                        });
                    }
                    let mut arr = [0u8; SIG_BYTES];
                    arr.copy_from_slice(bytes);
                    Ok(Self { bytes: arr })
                }

                /// Borrow the raw signature bytes.
                #[inline]
                pub const fn as_bytes(&self) -> &[u8; SIG_BYTES] {
                    &self.bytes
                }

                /// Return a copy of the raw signature bytes.
                #[inline]
                pub const fn to_bytes(&self) -> [u8; SIG_BYTES] {
                    self.bytes
                }
            }

            impl AsRef<[u8]> for Signature {
                #[inline]
                fn as_ref(&self) -> &[u8] {
                    &self.bytes
                }
            }

            impl From<Signature> for [u8; SIG_BYTES] {
                #[inline]
                fn from(sig: Signature) -> Self {
                    sig.bytes
                }
            }

            impl TryFrom<&[u8]> for Signature {
                type Error = Error;

                #[inline]
                fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                    Self::from_bytes(bytes)
                }
            }

            impl PolaronSigner for SigningKey {
                type VerifyingKey = VerifyingKey;
                type Signature = Signature;

                #[inline]
                fn verifying_key(&self) -> Self::VerifyingKey {
                    SigningKey::verifying_key(self)
                }

                #[inline]
                fn sign_hedged(&self, msg: &[u8], opt_rand: &[u8; 32]) -> Self::Signature {
                    SigningKey::sign_hedged(self, msg, opt_rand)
                }
            }

            impl PolaronVerifier<Signature> for VerifyingKey {
                #[inline]
                fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
                    VerifyingKey::verify(self, msg, signature)
                }
            }

            #[cfg(feature = "signature")]
            impl signature::SignatureEncoding for Signature {
                type Repr = [u8; SIG_BYTES];
            }

            #[cfg(feature = "signature")]
            impl signature::Keypair for SigningKey {
                type VerifyingKey = VerifyingKey;

                fn verifying_key(&self) -> Self::VerifyingKey {
                    SigningKey::verifying_key(self)
                }
            }

            #[cfg(feature = "signature")]
            impl signature::Signer<Signature> for SigningKey {
                fn try_sign(&self, msg: &[u8]) -> Result<Signature, signature::Error> {
                    Ok(self.sign_deterministic(msg))
                }
            }

            #[cfg(feature = "signature")]
            impl signature::Verifier<Signature> for VerifyingKey {
                fn verify(
                    &self,
                    msg: &[u8],
                    signature: &Signature,
                ) -> Result<(), signature::Error> {
                    VerifyingKey::verify(self, msg, signature)
                        .map_err(|_| signature::Error::new())
                }
            }

            #[cfg(feature = "rand_core")]
            impl signature::RandomizedSigner<Signature> for SigningKey {
                fn try_sign_with_rng(
                    &self,
                    rng: &mut impl signature::rand_core::CryptoRngCore,
                    msg: &[u8],
                ) -> Result<Signature, signature::Error> {
                    let mut opt_rand = [0u8; 32];
                    rng.fill_bytes(&mut opt_rand);
                    let sig = self.sign_hedged(msg, &opt_rand);
                    zeroize(&mut opt_rand);
                    Ok(sig)
                }
            }
        }
    };
}
