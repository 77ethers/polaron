use std::fs;
use std::path::PathBuf;

use polaron_pqc::{
    hybrid128f, hybrid128s, polaron128f, polaron128s, zeroize, Error, PolaronSigner,
    PolaronVerifier,
};

struct KatVector {
    sk_seed: [u8; 32],
    opt_rand: [u8; 32],
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).expect("invalid hex") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("invalid hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn extract_str_field(obj: &str, key: &str) -> String {
    let needle = format!("\"{key}\"");
    let pos = obj
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in KAT object"));
    let rest = &obj[pos + needle.len()..];
    let colon = rest.find(':').expect("missing ':'");
    let rest = &rest[colon + 1..];
    let q1 = rest.find('"').expect("missing opening quote");
    let rest = &rest[q1 + 1..];
    let q2 = rest.find('"').expect("missing closing quote");
    rest[..q2].to_string()
}

fn parse_kat_array(json: &str, array_key: &str) -> Vec<KatVector> {
    let needle = format!("\"{array_key}\"");
    let pos = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing array key {array_key}"));
    let rest = &json[pos + needle.len()..];
    let lbrack = rest.find('[').expect("missing '['");
    let mut depth = 0usize;
    let mut arr_end = None;
    for (idx, ch) in rest[lbrack..].char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    arr_end = Some(lbrack + idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let slice = &rest[lbrack + 1..arr_end.expect("unclosed '['")];

    let mut vectors = Vec::new();
    let mut obj_start = None;
    let mut brace_depth = 0usize;
    for (idx, ch) in slice.char_indices() {
        match ch {
            '{' => {
                if brace_depth == 0 {
                    obj_start = Some(idx);
                }
                brace_depth += 1;
            }
            '}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    let obj = &slice[obj_start.unwrap()..=idx];
                    let sk_seed_v = hex_decode(&extract_str_field(obj, "sk_seed_hex"));
                    let opt_rand_v = hex_decode(&extract_str_field(obj, "opt_rand_hex"));
                    let mut sk_seed = [0u8; 32];
                    let mut opt_rand = [0u8; 32];
                    sk_seed.copy_from_slice(&sk_seed_v);
                    opt_rand.copy_from_slice(&opt_rand_v);
                    vectors.push(KatVector {
                        sk_seed,
                        opt_rand,
                        pk: hex_decode(&extract_str_field(obj, "pk_hex")),
                        msg: hex_decode(&extract_str_field(obj, "msg_hex")),
                        sig: hex_decode(&extract_str_field(obj, "sig_hex")),
                    });
                }
            }
            _ => {}
        }
    }
    assert!(!vectors.is_empty(), "parsed zero KAT vectors for {array_key}");
    vectors
}

fn load_kat_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../test_vectors")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()))
}

#[test]
fn kat_polaron128f_bit_for_bit() {
    let json = load_kat_file("polaron128f_kat.json");
    let vecs = parse_kat_array(&json, "vectors");
    assert_eq!(vecs.len(), 3);

    for v in &vecs {
        let (sk, pk) = polaron128f::SigningKey::keypair_from_seed(v.sk_seed);
        assert_eq!(pk.as_bytes().as_slice(), v.pk.as_slice());

        let sig = sk.sign_hedged(&v.msg, &v.opt_rand);
        assert_eq!(sig.as_bytes().as_slice(), v.sig.as_slice());
        assert_eq!(pk.verify(&v.msg, &sig), Ok(()));

        // Tamper signature byte -> must reject
        let mut bad_bytes = sig.to_bytes();
        bad_bytes[123] ^= 0x01;
        let bad_sig = polaron128f::Signature::from_array(bad_bytes);
        assert_eq!(pk.verify(&v.msg, &bad_sig), Err(Error::InvalidSignature));

        // Tamper message -> must reject
        let mut bad_msg = v.msg.clone();
        bad_msg.push(0xAA);
        assert_eq!(pk.verify(&bad_msg, &sig), Err(Error::InvalidSignature));
    }
}

#[test]
fn kat_polaron128s_bit_for_bit() {
    let json = load_kat_file("polaron128s_kat.json");
    let vecs = parse_kat_array(&json, "vectors");
    assert_eq!(vecs.len(), 3);

    for v in &vecs {
        let (sk, pk) = polaron128s::SigningKey::keypair_from_seed(v.sk_seed);
        assert_eq!(pk.as_bytes().as_slice(), v.pk.as_slice());

        let sig = sk.sign_hedged(&v.msg, &v.opt_rand);
        assert_eq!(sig.as_bytes().as_slice(), v.sig.as_slice());
        assert_eq!(pk.verify(&v.msg, &sig), Ok(()));

        let mut bad_bytes = sig.to_bytes();
        bad_bytes[0] ^= 0x80;
        assert_eq!(
            pk.verify(&v.msg, &polaron128s::Signature::from_array(bad_bytes)),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn kat_hybrids_bit_for_bit_and_stripping_resistance() {
    let json = load_kat_file("polaron_hybrid_kat.json");

    for v in &parse_kat_array(&json, "ed25519_polaron128f") {
        let (sk, pk) = hybrid128f::SigningKey::keypair_from_seed(v.sk_seed);
        assert_eq!(pk.as_bytes().as_slice(), v.pk.as_slice());

        let sig = sk.sign_hedged(&v.msg, &v.opt_rand);
        assert_eq!(sig.as_bytes().as_slice(), v.sig.as_slice());
        assert_eq!(pk.verify(&v.msg, &sig), Ok(()));

        // Corrupt Ed25519 half only -> must reject
        let mut ed_bad = sig.to_bytes();
        ed_bad[10] ^= 0x01;
        assert_eq!(
            pk.verify(&v.msg, &hybrid128f::Signature::from_array(ed_bad)),
            Err(Error::InvalidSignature)
        );

        // Corrupt Polaron half only -> must reject
        let mut pq_bad = sig.to_bytes();
        pq_bad[100] ^= 0x01;
        assert_eq!(
            pk.verify(&v.msg, &hybrid128f::Signature::from_array(pq_bad)),
            Err(Error::InvalidSignature)
        );
    }

    for v in &parse_kat_array(&json, "ed25519_polaron128s") {
        let (sk, pk) = hybrid128s::SigningKey::keypair_from_seed(v.sk_seed);
        assert_eq!(pk.as_bytes().as_slice(), v.pk.as_slice());

        let sig = sk.sign_hedged(&v.msg, &v.opt_rand);
        assert_eq!(sig.as_bytes().as_slice(), v.sig.as_slice());
        assert_eq!(pk.verify(&v.msg, &sig), Ok(()));

        // Corrupt Ed25519 PK half -> must reject
        let mut pk_bad = pk.to_bytes();
        pk_bad[0] ^= 0x01;
        assert_eq!(
            hybrid128s::VerifyingKey::from_array(pk_bad).verify(&v.msg, &sig),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn traits_validation_redacted_debug_and_zeroize() {
    fn roundtrip_generic<S: PolaronSigner>(sk: &S, msg: &[u8])
    where
        S::VerifyingKey: PolaronVerifier<S::Signature>,
    {
        let pk = sk.verifying_key();
        let sig = sk.sign_deterministic(msg);
        assert_eq!(pk.verify(msg, &sig), Ok(()));
    }

    let seed = [0x42u8; 32];
    let sk = hybrid128s::SigningKey::from_seed(seed);
    roundtrip_generic(&sk, b"generic trait roundtrip");

    // Redacted Debug never leaks key material
    let dbg = format!("{sk:?}");
    assert!(dbg.contains("REDACTED"), "unexpected debug output: {dbg}");

    // Length checks
    assert_eq!(
        hybrid128s::VerifyingKey::from_bytes(&[0u8; 10]),
        Err(Error::InvalidLength {
            expected: hybrid128s::PK_BYTES,
            actual: 10
        })
    );
    assert_eq!(
        hybrid128s::Signature::from_bytes(&[0u8; 64]),
        Err(Error::InvalidLength {
            expected: hybrid128s::SIG_BYTES,
            actual: 64
        })
    );

    // Explicit zeroize
    let mut secret = [0xA5u8; 64];
    zeroize(&mut secret);
    assert!(secret.iter().all(|&b| b == 0));
}

#[cfg(feature = "signature")]
#[test]
fn rustcrypto_signature_trait_interop() {
    use signature::{Keypair, SignatureEncoding, Signer, Verifier};

    let sk = hybrid128s::SigningKey::from_seed([0x11u8; 32]);
    let pk = Keypair::verifying_key(&sk);
    let msg = b"RustCrypto signature::Signer interop";
    let sig: hybrid128s::Signature = Signer::sign(&sk, msg);

    let encoded = SignatureEncoding::to_bytes(&sig);
    assert_eq!(encoded.len(), hybrid128s::SIG_BYTES);
    let decoded = hybrid128s::Signature::try_from(encoded.as_slice()).unwrap();
    assert_eq!(decoded, sig);
    assert!(Verifier::verify(&pk, msg, &decoded).is_ok());
    assert!(Verifier::verify(&pk, b"wrong msg", &decoded).is_err());
}

#[cfg(feature = "rand_core")]
#[test]
fn rustcrypto_randomized_signer_hedged() {
    use signature::rand_core::{CryptoRng, RngCore};
    use signature::{RandomizedSigner, Verifier};

    struct FixedTestRng(u8);
    impl RngCore for FixedTestRng {
        fn next_u32(&mut self) -> u32 {
            u32::from_le_bytes([self.0; 4])
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_le_bytes([self.0; 8])
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(self.0);
            self.0 = self.0.wrapping_add(1);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), signature::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for FixedTestRng {}

    let sk = polaron128s::SigningKey::from_seed([0x22u8; 32]);
    let pk = sk.verifying_key();
    let mut rng = FixedTestRng(0x5A);
    let sig1 = sk.sign_with_rng(&mut rng, b"hedged message");
    let sig2 = sk.sign_with_rng(&mut rng, b"hedged message");
    assert_ne!(sig1, sig2, "hedged signatures with different RNG must differ");
    assert!(Verifier::verify(&pk, b"hedged message", &sig1).is_ok());
    assert!(Verifier::verify(&pk, b"hedged message", &sig2).is_ok());
}
