package polaron

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type katVector struct {
	ID         int    `json:"id"`
	SkSeedHex  string `json:"sk_seed_hex"`
	OptRandHex string `json:"opt_rand_hex"`
	PkHex      string `json:"pk_hex"`
	MsgHex     string `json:"msg_hex"`
	SigHex     string `json:"sig_hex"`
}

type standaloneKatFile struct {
	Algorithm string      `json:"algorithm"`
	Vectors   []katVector `json:"vectors"`
}

type hybridKatFile struct {
	Algorithm          string      `json:"algorithm"`
	Ed25519Polaron128f []katVector `json:"ed25519_polaron128f"`
	Ed25519Polaron128s []katVector `json:"ed25519_polaron128s"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode failed: %v", err)
	}
	return b
}

func katPath(name string) string {
	return filepath.Join("..", "..", "..", "test_vectors", name)
}

func verifyVectors(t *testing.T, scheme Scheme, vectors []katVector, checkHybridSplit bool) {
	t.Helper()
	if len(vectors) != 3 {
		t.Fatalf("%s: expected 3 KAT vectors, got %d", scheme, len(vectors))
	}
	for _, v := range vectors {
		seed := mustHex(t, v.SkSeedHex)
		optRandSlice := mustHex(t, v.OptRandHex)
		expectedPk := mustHex(t, v.PkHex)
		msg := mustHex(t, v.MsgHex)
		expectedSig := mustHex(t, v.SigHex)

		var optRand [32]byte
		copy(optRand[:], optRandSlice)

		priv, err := NewKeyFromSeed(scheme, seed)
		if err != nil {
			t.Fatalf("%s KAT[%d] keygen: %v", scheme, v.ID, err)
		}
		pub := priv.PublicKey()
		if !bytes.Equal(pub.Bytes(), expectedPk) {
			t.Fatalf("%s KAT[%d] PK mismatch", scheme, v.ID)
		}

		sig, err := priv.SignHedged(msg, optRand)
		if err != nil {
			t.Fatalf("%s KAT[%d] sign: %v", scheme, v.ID, err)
		}
		if !bytes.Equal(sig, expectedSig) {
			t.Fatalf("%s KAT[%d] signature mismatch", scheme, v.ID)
		}
		if !pub.Verify(msg, sig) {
			t.Fatalf("%s KAT[%d] verify failed", scheme, v.ID)
		}

		// Tampered signature must fail
		badSig := append([]byte(nil), sig...)
		badSig[len(badSig)/2] ^= 0x01
		if pub.Verify(msg, badSig) {
			t.Fatalf("%s KAT[%d] accepted tampered signature", scheme, v.ID)
		}

		// Tampered message must fail
		badMsg := append(append([]byte(nil), msg...), 0xFF)
		if pub.Verify(badMsg, sig) {
			t.Fatalf("%s KAT[%d] accepted tampered message", scheme, v.ID)
		}

		if checkHybridSplit {
			edBad := append([]byte(nil), sig...)
			edBad[9] ^= 0x01
			if pub.Verify(msg, edBad) {
				t.Fatalf("%s KAT[%d] accepted corrupted Ed25519 half", scheme, v.ID)
			}
			pqBad := append([]byte(nil), sig...)
			pqBad[64+21] ^= 0x01
			if pub.Verify(msg, pqBad) {
				t.Fatalf("%s KAT[%d] accepted corrupted Polaron half", scheme, v.ID)
			}
			pkBadBytes := pub.Bytes()
			pkBadBytes[0] ^= 0x01
			pkBad, err := NewPublicKey(scheme, pkBadBytes)
			if err != nil {
				t.Fatalf("NewPublicKey failed: %v", err)
			}
			if pkBad.Verify(msg, sig) {
				t.Fatalf("%s KAT[%d] accepted corrupted Ed25519 PK half", scheme, v.ID)
			}
		}
		priv.Zeroize()
	}
}

func TestKATsBitForBit(t *testing.T) {
	raw128f, err := os.ReadFile(katPath("polaron128f_kat.json"))
	if err != nil {
		t.Fatalf("read 128f KAT: %v", err)
	}
	var k128f standaloneKatFile
	if err := json.Unmarshal(raw128f, &k128f); err != nil {
		t.Fatalf("parse 128f KAT: %v", err)
	}
	verifyVectors(t, Polaron128f, k128f.Vectors, false)

	raw128s, err := os.ReadFile(katPath("polaron128s_kat.json"))
	if err != nil {
		t.Fatalf("read 128s KAT: %v", err)
	}
	var k128s standaloneKatFile
	if err := json.Unmarshal(raw128s, &k128s); err != nil {
		t.Fatalf("parse 128s KAT: %v", err)
	}
	verifyVectors(t, Polaron128s, k128s.Vectors, false)

	rawHyb, err := os.ReadFile(katPath("polaron_hybrid_kat.json"))
	if err != nil {
		t.Fatalf("read hybrid KAT: %v", err)
	}
	var kHyb hybridKatFile
	if err := json.Unmarshal(rawHyb, &kHyb); err != nil {
		t.Fatalf("parse hybrid KAT: %v", err)
	}
	verifyVectors(t, Hybrid128f, kHyb.Ed25519Polaron128f, true)
	verifyVectors(t, Hybrid128s, kHyb.Ed25519Polaron128s, true)
}

func TestCryptoSignerInterface(t *testing.T) {
	for _, scheme := range []Scheme{Polaron128f, Polaron128s, Hybrid128f, Hybrid128s} {
		pub, priv, err := GenerateKey(scheme, rand.Reader)
		if err != nil {
			t.Fatalf("%s GenerateKey: %v", scheme, err)
		}
		var signer crypto.Signer = priv
		msg := []byte("Go crypto.Signer compliance test for " + scheme.String())

		sig1, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			t.Fatalf("%s crypto.Signer.Sign: %v", scheme, err)
		}
		sig2, err := signer.Sign(nil, msg, nil)
		if err != nil {
			t.Fatalf("%s crypto.Signer.Sign(nil, nil): %v", scheme, err)
		}
		if bytes.Equal(sig1, sig2) {
			t.Fatalf("%s hedged signatures must differ", scheme)
		}

		pubFromSigner, ok := signer.Public().(PublicKey)
		if !ok || !pubFromSigner.Equal(pub) {
			t.Fatalf("%s signer.Public() mismatch", scheme)
		}
		if !pubFromSigner.Verify(msg, sig1) || !pubFromSigner.Verify(msg, sig2) {
			t.Fatalf("%s verify failed on crypto.Signer output", scheme)
		}

		// Pre-hashed SignerOpts must be rejected cleanly
		if _, err := signer.Sign(rand.Reader, msg, crypto.SHA256); err != ErrPrehashedNotAllow {
			t.Fatalf("%s expected ErrPrehashedNotAllow, got %v", scheme, err)
		}

		// Empty message roundtrip
		sigEmpty, err := priv.SignDeterministic(nil)
		if err != nil || !pub.Verify(nil, sigEmpty) {
			t.Fatalf("%s empty message deterministic sign/verify failed: %v", scheme, err)
		}

		// Zeroize wipes secret seed
		priv.Zeroize()
		if !bytes.Equal(priv.Seed(), make([]byte, SeedSize)) {
			t.Fatalf("%s Zeroize did not wipe seed", scheme)
		}
	}
}

func BenchmarkHybrid128sSign(b *testing.B) {
	_, priv, err := GenerateKey(Hybrid128s, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	defer priv.Zeroize()
	msg := []byte("benchmark payload")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := priv.Sign(rand.Reader, msg, crypto.Hash(0)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHybrid128sVerify(b *testing.B) {
	pub, priv, err := GenerateKey(Hybrid128s, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	defer priv.Zeroize()
	msg := []byte("benchmark payload")
	sig, err := priv.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !pub.Verify(msg, sig) {
			b.Fatal("verify failed")
		}
	}
}
