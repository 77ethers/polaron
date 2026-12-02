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

const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn add_ed25519_l_to_s(sig: &mut [u8]) {
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = (sig[32 + i] as u16) + (ED25519_L[i] as u16) + carry;
        sig[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
}

macro_rules! check_from_bytes_lengths {
    ($mod:ident) => {{
        for bad_len in [0usize, $mod::SK_BYTES - 1, $mod::SK_BYTES + 1] {
            let buf = vec![0xAAu8; bad_len];
            assert_eq!(
                $mod::SigningKey::from_bytes(&buf).unwrap_err(),
                Error::InvalidLength {
                    expected: $mod::SK_BYTES,
                    actual: bad_len,
                }
            );
        }
        let seed_buf = [0x33u8; $mod::SK_BYTES];
        let sk = $mod::SigningKey::from_bytes(&seed_buf).expect("exact SK_BYTES");
        assert_eq!(sk.to_bytes(), seed_buf);

        for bad_len in [0usize, $mod::PK_BYTES - 1, $mod::PK_BYTES + 1] {
            let buf = vec![0xBBu8; bad_len];
            assert_eq!(
                $mod::VerifyingKey::from_bytes(&buf),
                Err(Error::InvalidLength {
                    expected: $mod::PK_BYTES,
                    actual: bad_len,
                })
            );
        }
        let pk = sk.verifying_key();
        let pk_rt = $mod::VerifyingKey::from_bytes(pk.as_bytes()).expect("exact PK_BYTES");
        assert_eq!(pk_rt, pk);

        for bad_len in [0usize, $mod::SIG_BYTES - 1, $mod::SIG_BYTES + 1] {
            let buf = vec![0xCCu8; bad_len];
            assert_eq!(
                $mod::Signature::from_bytes(&buf),
                Err(Error::InvalidLength {
                    expected: $mod::SIG_BYTES,
                    actual: bad_len,
                })
            );
        }
        let sig = sk.sign_deterministic(b"len-check");
        let sig_rt = $mod::Signature::from_bytes(sig.as_bytes()).expect("exact SIG_BYTES");
        assert_eq!(sig_rt, sig);
        assert_eq!(pk_rt.verify(b"len-check", &sig_rt), Ok(()));
    }};
}

#[test]
fn from_bytes_invalid_lengths_all_four_schemes() {
    check_from_bytes_lengths!(polaron128f);
    check_from_bytes_lengths!(polaron128s);
    check_from_bytes_lengths!(hybrid128f);
    check_from_bytes_lengths!(hybrid128s);
}

macro_rules! check_empty_and_large_msg {
    ($mod:ident) => {{
        let (sk, pk) = $mod::SigningKey::keypair_from_seed([0x77u8; 32]);
        let opt_rand = [0x5Cu8; 32];

        // Explicit empty &[] message: deterministic + hedged
        let sig_empty_det = sk.sign_deterministic(&[]);
        let sig_empty_hed = sk.sign_hedged(&[], &opt_rand);
        assert_ne!(sig_empty_det, sig_empty_hed);
        assert_eq!(pk.verify(&[], &sig_empty_det), Ok(()));
        assert_eq!(pk.verify(&[], &sig_empty_hed), Ok(()));
        assert_eq!(pk.verify(&[0u8], &sig_empty_det), Err(Error::InvalidSignature));

        // 64 KiB large message: hedged + tamper rejection
        let mut large: Vec<u8> = (0..65536usize)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8)
            .collect();
        let sig_large = sk.sign_hedged(&large, &opt_rand);
        assert_eq!(pk.verify(&large, &sig_large), Ok(()));
        large[32768] ^= 0x01;
        assert_eq!(pk.verify(&large, &sig_large), Err(Error::InvalidSignature));
    }};
}

#[test]
fn empty_and_64kib_messages_all_four_schemes() {
    check_empty_and_large_msg!(polaron128f);
    check_empty_and_large_msg!(polaron128s);
    check_empty_and_large_msg!(hybrid128f);
    check_empty_and_large_msg!(hybrid128s);
}

#[cfg(feature = "signature")]
#[test]
fn rustcrypto_traits_empty_and_64kib_all_four_schemes() {
    use signature::{Signer, Verifier};

    let large: Vec<u8> = (0..65536usize).map(|i| (i & 0xff) as u8).collect();
    let mut bad_large = large.clone();
    bad_large[12345] ^= 0x80;

    macro_rules! check_rc {
        ($mod:ident) => {{
            let (sk, pk) = $mod::SigningKey::keypair_from_seed([0x99u8; 32]);
            let sig_empty: $mod::Signature = Signer::sign(&sk, &[]);
            assert!(Verifier::verify(&pk, &[], &sig_empty).is_ok());
            assert!(Verifier::verify(&pk, &[1u8], &sig_empty).is_err());

            let sig_large: $mod::Signature = Signer::sign(&sk, &large);
            assert!(Verifier::verify(&pk, &large, &sig_large).is_ok());
            assert!(Verifier::verify(&pk, &bad_large, &sig_large).is_err());
        }};
    }

    check_rc!(polaron128f);
    check_rc!(polaron128s);
    check_rc!(hybrid128f);
    check_rc!(hybrid128s);
}

#[test]
fn adversarial_malleability_stripping_and_hybrid_tamper() {
    let seed = [0x4Du8; 32];
    let msg = b"adversarial malleability & stripping checks";

    // Standalone Polaron-128f: non-canonical F_251 byte (253, 251, 255) in sig & PK
    {
        let (sk, pk) = polaron128f::SigningKey::keypair_from_seed(seed);
        let sig = sk.sign_deterministic(msg);
        assert_eq!(pk.verify(msg, &sig), Ok(()));

        for (off, val) in [(96usize, 253u8), (1608, 251), (1626, 255)] {
            let mut bad = sig.to_bytes();
            bad[off] = val;
            assert_eq!(
                pk.verify(msg, &polaron128f::Signature::from_array(bad)),
                Err(Error::InvalidSignature)
            );
        }

        let mut bad_pk = pk.to_bytes();
        bad_pk[32] = 253;
        assert_eq!(
            polaron128f::VerifyingKey::from_array(bad_pk).verify(msg, &sig),
            Err(Error::InvalidSignature)
        );
    }

    // Both hybrid128f and hybrid128s: PK halves, sig halves, stripping, S+L, and F_251
    macro_rules! check_hybrid_adversarial {
        ($hmod:ident, $smod:ident, $is_128f:expr) => {{
            let (sk, pk) = $hmod::SigningKey::keypair_from_seed(seed);
            let sig = sk.sign_deterministic(msg);
            assert_eq!(pk.verify(msg, &sig), Ok(()));

            // Ed25519 PK half tamper
            let mut pk_ed_bad = pk.to_bytes();
            pk_ed_bad[0] ^= 0x01;
            assert_eq!(
                $hmod::VerifyingKey::from_array(pk_ed_bad).verify(msg, &sig),
                Err(Error::InvalidSignature)
            );

            // PQ PK half tamper (offset 40 = 32 + 8)
            let mut pk_pq_bad = pk.to_bytes();
            pk_pq_bad[40] ^= 0x01;
            assert_eq!(
                $hmod::VerifyingKey::from_array(pk_pq_bad).verify(msg, &sig),
                Err(Error::InvalidSignature)
            );

            // Ed25519 sig half tamper
            let mut sig_ed_bad = sig.to_bytes();
            sig_ed_bad[12] ^= 0x01;
            assert_eq!(
                pk.verify(msg, &$hmod::Signature::from_array(sig_ed_bad)),
                Err(Error::InvalidSignature)
            );

            // PQ sig half tamper
            let mut sig_pq_bad = sig.to_bytes();
            sig_pq_bad[64 + 25] ^= 0x01;
            assert_eq!(
                pk.verify(msg, &$hmod::Signature::from_array(sig_pq_bad)),
                Err(Error::InvalidSignature)
            );

            // Length-stripped signatures rejected by from_bytes
            assert_eq!(
                $hmod::Signature::from_bytes(&sig.as_bytes()[..64]),
                Err(Error::InvalidLength {
                    expected: $hmod::SIG_BYTES,
                    actual: 64,
                })
            );
            assert_eq!(
                $hmod::Signature::from_bytes(&sig.as_bytes()[64..]),
                Err(Error::InvalidLength {
                    expected: $hmod::SIG_BYTES,
                    actual: $smod::SIG_BYTES,
                })
            );

            // Cryptographic stripping: hybrid PQ half must NOT verify under standalone scheme
            let pq_pk = $smod::VerifyingKey::from_bytes(&pk.as_bytes()[32..]).unwrap();
            let pq_sig = $smod::Signature::from_bytes(&sig.as_bytes()[64..]).unwrap();
            assert_eq!(pq_pk.verify(msg, &pq_sig), Err(Error::InvalidSignature));

            // Standalone signature padded into hybrid slot must NOT verify
            let (st_sk, _) = $smod::SigningKey::keypair_from_seed(seed);
            let st_sig = st_sk.sign_deterministic(msg);
            let mut forged = [0u8; $hmod::SIG_BYTES];
            forged[64..].copy_from_slice(st_sig.as_bytes());
            assert_eq!(
                pk.verify(msg, &$hmod::Signature::from_array(forged)),
                Err(Error::InvalidSignature)
            );

            // Non-canonical Ed25519 scalar S + L must reject
            let mut non_canon_ed = sig.to_bytes();
            add_ed25519_l_to_s(&mut non_canon_ed);
            assert_eq!(
                pk.verify(msg, &$hmod::Signature::from_array(non_canon_ed)),
                Err(Error::InvalidSignature)
            );

            // Non-canonical F_251 byte in hybrid128f PQ half
            if $is_128f {
                for (off, val) in [(64usize + 96, 253u8), (64 + 1608, 251), (64 + 1626, 255)] {
                    let mut bad_f251 = sig.to_bytes();
                    bad_f251[off] = val;
                    assert_eq!(
                        pk.verify(msg, &$hmod::Signature::from_array(bad_f251)),
                        Err(Error::InvalidSignature)
                    );
                }
                let mut bad_pk_f251 = pk.to_bytes();
                bad_pk_f251[64] = 253;
                assert_eq!(
                    $hmod::VerifyingKey::from_array(bad_pk_f251).verify(msg, &sig),
                    Err(Error::InvalidSignature)
                );
            }
        }};
    }

    check_hybrid_adversarial!(hybrid128f, polaron128f, true);
    check_hybrid_adversarial!(hybrid128s, polaron128s, false);
}

#[test]
fn multithreaded_stress_and_send_sync_all_four_schemes() {
    use std::sync::Arc;
    use std::thread;

    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<polaron128f::SigningKey>();
    assert_send_sync::<polaron128f::VerifyingKey>();
    assert_send_sync::<polaron128f::Signature>();
    assert_send_sync::<polaron128s::SigningKey>();
    assert_send_sync::<polaron128s::VerifyingKey>();
    assert_send_sync::<polaron128s::Signature>();
    assert_send_sync::<hybrid128f::SigningKey>();
    assert_send_sync::<hybrid128f::VerifyingKey>();
    assert_send_sync::<hybrid128f::Signature>();
    assert_send_sync::<hybrid128s::SigningKey>();
    assert_send_sync::<hybrid128s::VerifyingKey>();
    assert_send_sync::<hybrid128s::Signature>();

    let shared_128f = Arc::new(polaron128f::SigningKey::keypair_from_seed([0x01u8; 32]));
    let shared_128s = Arc::new(polaron128s::SigningKey::keypair_from_seed([0x02u8; 32]));
    let shared_h128f = Arc::new(hybrid128f::SigningKey::keypair_from_seed([0x03u8; 32]));
    let shared_h128s = Arc::new(hybrid128s::SigningKey::keypair_from_seed([0x04u8; 32]));

    let mut handles = Vec::new();
    for tid in 0u8..8 {
        let s128f = Arc::clone(&shared_128f);
        let s128s = Arc::clone(&shared_128s);
        let sh128f = Arc::clone(&shared_h128f);
        let sh128s = Arc::clone(&shared_h128s);

        handles.push(thread::spawn(move || {
            for iter in 0u8..2 {
                let msg = [tid, iter, 0xCA, 0xFE, 0xBA, 0xBE];
                let opt = [tid.wrapping_mul(17).wrapping_add(iter); 32];

                let sig = s128f.0.sign_hedged(&msg, &opt);
                assert_eq!(s128f.1.verify(&msg, &sig), Ok(()));

                let sig = s128s.0.sign_hedged(&msg, &opt);
                assert_eq!(s128s.1.verify(&msg, &sig), Ok(()));

                let sig = sh128f.0.sign_hedged(&msg, &opt);
                assert_eq!(sh128f.1.verify(&msg, &sig), Ok(()));

                let sig = sh128s.0.sign_hedged(&msg, &opt);
                assert_eq!(sh128s.1.verify(&msg, &sig), Ok(()));

                // Fresh per-thread keygen + sign + verify + tamper reject
                let seed = [tid.wrapping_mul(31).wrapping_add(iter.wrapping_mul(7)); 32];
                let (lsk, lpk) = hybrid128s::SigningKey::keypair_from_seed(seed);
                let lsig = lsk.sign_deterministic(&msg);
                assert_eq!(lpk.verify(&msg, &lsig), Ok(()));
                let mut bad = lsig.to_bytes();
                bad[64 + 10] ^= 0x01;
                assert_eq!(
                    lpk.verify(&msg, &hybrid128s::Signature::from_array(bad)),
                    Err(Error::InvalidSignature)
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
}
