package polaron

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// RFC 8032 Ed25519 group order L (256-bit little-endian).
var ed25519L = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

func addEd25519LToS(sig []byte) {
	var carry uint32
	for i := 0; i < 32; i++ {
		sum := uint32(sig[32+i]) + uint32(ed25519L[i]) + carry
		sig[32+i] = byte(sum & 0xff)
		carry = sum >> 8
	}
}

var allSchemes = []Scheme{Polaron128f, Polaron128s, Hybrid128f, Hybrid128s}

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
			pkPqBadBytes := pub.Bytes()
			pkPqBadBytes[40] ^= 0x01
			pkPqBad, err := NewPublicKey(scheme, pkPqBadBytes)
			if err != nil {
				t.Fatalf("NewPublicKey failed: %v", err)
			}
			if pkPqBad.Verify(msg, sig) {
				t.Fatalf("%s KAT[%d] accepted corrupted Polaron PK half", scheme, v.ID)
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
	for _, scheme := range allSchemes {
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

func TestWrongLengthInputsAllSchemes(t *testing.T) {
	msg := []byte("wrong length input validation")
	for _, scheme := range allSchemes {
		pkLen := scheme.PublicKeySize()
		sigLen := scheme.SignatureSize()

		// Wrong-length public keys: 0, len-1, len+1
		for _, badLen := range []int{0, pkLen - 1, pkLen + 1} {
			if _, err := NewPublicKey(scheme, make([]byte, badLen)); !errors.Is(err, ErrInvalidPublicKey) {
				t.Fatalf("%s NewPublicKey(len=%d): expected ErrInvalidPublicKey, got %v", scheme, badLen, err)
			}
		}

		// Wrong-length seeds: 0, len-1, len+1
		for _, badLen := range []int{0, SeedSize - 1, SeedSize + 1} {
			if _, err := NewKeyFromSeed(scheme, make([]byte, badLen)); !errors.Is(err, ErrInvalidSeedSize) {
				t.Fatalf("%s NewKeyFromSeed(len=%d): expected ErrInvalidSeedSize, got %v", scheme, badLen, err)
			}
		}

		pub, priv, err := GenerateKey(scheme, rand.Reader)
		if err != nil {
			t.Fatalf("%s GenerateKey: %v", scheme, err)
		}
		sig, err := priv.SignDeterministic(msg)
		if err != nil {
			t.Fatalf("%s SignDeterministic: %v", scheme, err)
		}

		// Wrong-length signatures: nil, 0, len-1, len+1
		if pub.Verify(msg, nil) {
			t.Fatalf("%s Verify accepted nil signature", scheme)
		}
		if pub.Verify(msg, []byte{}) {
			t.Fatalf("%s Verify accepted empty signature", scheme)
		}
		if pub.Verify(msg, sig[:sigLen-1]) {
			t.Fatalf("%s Verify accepted truncated signature (len-1)", scheme)
		}
		overSig := append(append([]byte(nil), sig...), 0x00)
		if pub.Verify(msg, overSig) {
			t.Fatalf("%s Verify accepted over-length signature (len+1)", scheme)
		}
		priv.Zeroize()
	}
}

func TestInvalidSchemeZeroValuesShortReaderAndEqual(t *testing.T) {
	// Invalid Scheme enum values
	for _, invalid := range []Scheme{Scheme(4), Scheme(99), Scheme(255)} {
		if !strings.HasPrefix(invalid.String(), "UnknownScheme(") {
			t.Fatalf("unexpected String() for invalid scheme %d: %q", invalid, invalid.String())
		}
		if invalid.PublicKeySize() != 0 || invalid.SignatureSize() != 0 {
			t.Fatalf("invalid scheme %d reported non-zero sizes", invalid)
		}
		if _, err := NewPublicKey(invalid, make([]byte, 64)); !errors.Is(err, ErrInvalidScheme) {
			t.Fatalf("NewPublicKey(%d): expected ErrInvalidScheme, got %v", invalid, err)
		}
		if _, err := NewKeyFromSeed(invalid, make([]byte, SeedSize)); !errors.Is(err, ErrInvalidScheme) {
			t.Fatalf("NewKeyFromSeed(%d): expected ErrInvalidScheme, got %v", invalid, err)
		}
		if _, _, err := GenerateKey(invalid, rand.Reader); !errors.Is(err, ErrInvalidScheme) {
			t.Fatalf("GenerateKey(%d): expected ErrInvalidScheme, got %v", invalid, err)
		}
		badPriv := PrivateKey{scheme: invalid, seed: make([]byte, SeedSize)}
		if _, err := badPriv.SignHedged([]byte("msg"), [32]byte{}); !errors.Is(err, ErrInvalidScheme) {
			t.Fatalf("PrivateKey(%d).SignHedged: expected ErrInvalidScheme, got %v", invalid, err)
		}
		badPub := PublicKey{scheme: invalid, bytes: make([]byte, 64)}
		if badPub.Verify([]byte("msg"), make([]byte, 64)) {
			t.Fatalf("PublicKey(%d).Verify returned true", invalid)
		}
	}

	// Zero-value PublicKey and PrivateKey
	var zeroPub PublicKey
	if zeroPub.Verify([]byte("msg"), make([]byte, Polaron128fSignatureSize)) {
		t.Fatal("zero-value PublicKey.Verify returned true")
	}
	if zeroPub.Verify(nil, nil) {
		t.Fatal("zero-value PublicKey.Verify(nil, nil) returned true")
	}

	var zeroPriv PrivateKey
	if _, err := zeroPriv.SignHedged([]byte("msg"), [32]byte{}); !errors.Is(err, ErrInvalidSeedSize) {
		t.Fatalf("zero-value PrivateKey.SignHedged: expected ErrInvalidSeedSize, got %v", err)
	}
	if _, err := zeroPriv.SignDeterministic([]byte("msg")); !errors.Is(err, ErrInvalidSeedSize) {
		t.Fatalf("zero-value PrivateKey.SignDeterministic: expected ErrInvalidSeedSize, got %v", err)
	}
	if _, err := zeroPriv.Sign(rand.Reader, []byte("msg"), nil); !errors.Is(err, ErrInvalidSeedSize) {
		t.Fatalf("zero-value PrivateKey.Sign: expected ErrInvalidSeedSize, got %v", err)
	}
	zeroPriv.Zeroize() // must not panic

	// Short io.Reader error handling on GenerateKey and Sign
	for _, scheme := range allSchemes {
		if _, _, err := GenerateKey(scheme, bytes.NewReader(make([]byte, 10))); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%s GenerateKey(shortReader): expected ErrUnexpectedEOF, got %v", scheme, err)
		}
		if _, _, err := GenerateKey(scheme, bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
			t.Fatalf("%s GenerateKey(emptyReader): expected EOF, got %v", scheme, err)
		}

		_, priv, err := GenerateKey(scheme, nil) // nil reader falls back to crypto/rand.Reader
		if err != nil {
			t.Fatalf("%s GenerateKey(nil): %v", scheme, err)
		}
		if _, err := priv.Sign(bytes.NewReader(make([]byte, 15)), []byte("msg"), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%s Sign(shortReader): expected ErrUnexpectedEOF, got %v", scheme, err)
		}
		if _, err := priv.Sign(bytes.NewReader(nil), []byte("msg"), nil); !errors.Is(err, io.EOF) {
			t.Fatalf("%s Sign(emptyReader): expected EOF, got %v", scheme, err)
		}
		priv.Zeroize()
	}

	// Equal comparisons (PublicKey & PrivateKey)
	seedA := bytes.Repeat([]byte{0x11}, SeedSize)
	seedB := bytes.Repeat([]byte{0x22}, SeedSize)
	privA1, err := NewKeyFromSeed(Hybrid128s, seedA)
	if err != nil {
		t.Fatal(err)
	}
	defer privA1.Zeroize()
	privA2, err := NewKeyFromSeed(Hybrid128s, seedA)
	if err != nil {
		t.Fatal(err)
	}
	defer privA2.Zeroize()
	privB, err := NewKeyFromSeed(Hybrid128s, seedB)
	if err != nil {
		t.Fatal(err)
	}
	defer privB.Zeroize()
	privOtherScheme, err := NewKeyFromSeed(Polaron128s, seedA)
	if err != nil {
		t.Fatal(err)
	}
	defer privOtherScheme.Zeroize()

	pubA1 := privA1.PublicKey()
	pubA2 := privA2.PublicKey()
	pubB := privB.PublicKey()
	pubOtherScheme := privOtherScheme.PublicKey()

	if pubA1.Scheme() != Hybrid128s || privA1.Scheme() != Hybrid128s {
		t.Fatal("Scheme() getter mismatch")
	}
	var nilPubPtr *PublicKey
	var nilPrivPtr *PrivateKey
	if !pubA1.Equal(pubA2) || !pubA1.Equal(&pubA2) {
		t.Fatal("identical PublicKeys should be Equal")
	}
	if pubA1.Equal(pubB) || pubA1.Equal(pubOtherScheme) || pubA1.Equal(nilPubPtr) || pubA1.Equal("not a key") {
		t.Fatal("non-matching PublicKey.Equal unexpectedly returned true")
	}
	if !privA1.Equal(privA2) || !privA1.Equal(&privA2) {
		t.Fatal("identical PrivateKeys should be Equal")
	}
	if privA1.Equal(privB) || privA1.Equal(privOtherScheme) || privA1.Equal(nilPrivPtr) || privA1.Equal(42) {
		t.Fatal("non-matching PrivateKey.Equal unexpectedly returned true")
	}
}

func TestEmptyParityAndLargeMessage64KiB(t *testing.T) {
	largeMsg := make([]byte, 65536)
	for i := range largeMsg {
		largeMsg[i] = byte((i*31 + 7) & 0xff)
	}

	for _, scheme := range allSchemes {
		pub, priv, err := GenerateKey(scheme, rand.Reader)
		if err != nil {
			t.Fatalf("%s GenerateKey: %v", scheme, err)
		}

		// Non-nil empty []byte{} vs nil parity
		sigNil, err := priv.SignDeterministic(nil)
		if err != nil {
			t.Fatalf("%s SignDeterministic(nil): %v", scheme, err)
		}
		sigEmpty, err := priv.SignDeterministic([]byte{})
		if err != nil {
			t.Fatalf("%s SignDeterministic([]byte{}): %v", scheme, err)
		}
		if !bytes.Equal(sigNil, sigEmpty) {
			t.Fatalf("%s nil and non-nil empty []byte{} produced different signatures", scheme)
		}
		if !pub.Verify(nil, sigEmpty) || !pub.Verify([]byte{}, sigNil) {
			t.Fatalf("%s empty message parity verify failed", scheme)
		}

		// 64 KiB large message sign & verify + 1-bit tamper rejection
		sigLarge, err := priv.Sign(rand.Reader, largeMsg, nil)
		if err != nil {
			t.Fatalf("%s 64 KiB Sign: %v", scheme, err)
		}
		if !pub.Verify(largeMsg, sigLarge) {
			t.Fatalf("%s 64 KiB Verify failed", scheme)
		}
		tampered := append([]byte(nil), largeMsg...)
		tampered[32768] ^= 0x01
		if pub.Verify(tampered, sigLarge) {
			t.Fatalf("%s accepted tampered 64 KiB message", scheme)
		}
		priv.Zeroize()
	}
}

func TestMalleabilityStrippingAndHybridTamper(t *testing.T) {
	msg := []byte("malleability, canonical encoding, and stripping resistance")
	seed := bytes.Repeat([]byte{0x5A}, SeedSize)

	// 1. Standalone Polaron-128f: non-canonical F_251 bytes in sig & PK
	{
		priv, err := NewKeyFromSeed(Polaron128f, seed)
		if err != nil {
			t.Fatal(err)
		}
		defer priv.Zeroize()
		pub := priv.PublicKey()
		sig, err := priv.SignDeterministic(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !pub.Verify(msg, sig) {
			t.Fatal("Polaron128f baseline verify failed")
		}

		for _, tc := range []struct {
			off int
			val byte
		}{
			{96, 253},   // delta_0[0]
			{1608, 251}, // u_tilde[0]
			{1626, 255}, // A1_tilde[0]
		} {
			badSig := append([]byte(nil), sig...)
			badSig[tc.off] = tc.val
			if pub.Verify(msg, badSig) {
				t.Fatalf("Polaron128f accepted non-canonical F_251 byte %d at offset %d", tc.val, tc.off)
			}
		}

		badPkBytes := pub.Bytes()
		badPkBytes[32] = 253 // v_pub[0]
		badPk, err := NewPublicKey(Polaron128f, badPkBytes)
		if err != nil {
			t.Fatal(err)
		}
		if badPk.Verify(msg, sig) {
			t.Fatal("Polaron128f accepted non-canonical F_251 byte in public key")
		}
	}

	// 2. Hybrid128f & Hybrid128s: PQ PK half tamper, stripping, non-canonical S+L, non-canonical F_251
	for _, tc := range []struct {
		hybrid     Scheme
		standalone Scheme
		is128f     bool
	}{
		{Hybrid128f, Polaron128f, true},
		{Hybrid128s, Polaron128s, false},
	} {
		priv, err := NewKeyFromSeed(tc.hybrid, seed)
		if err != nil {
			t.Fatal(err)
		}
		defer priv.Zeroize()
		pub := priv.PublicKey()
		sig, err := priv.SignDeterministic(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !pub.Verify(msg, sig) {
			t.Fatalf("%s baseline verify failed", tc.hybrid)
		}

		// Hybrid PQ public-key half tamper (pk[40] ^= 1)
		pkBytes := pub.Bytes()
		pkBytes[40] ^= 0x01
		pkPqBad, err := NewPublicKey(tc.hybrid, pkBytes)
		if err != nil {
			t.Fatal(err)
		}
		if pkPqBad.Verify(msg, sig) {
			t.Fatalf("%s accepted tampered PQ PK half (pk[40])", tc.hybrid)
		}

		// Length-stripped signatures (Ed25519-only 64B and PQ-only)
		if pub.Verify(msg, sig[:64]) {
			t.Fatalf("%s accepted stripped Ed25519-only signature", tc.hybrid)
		}
		if pub.Verify(msg, sig[64:]) {
			t.Fatalf("%s accepted stripped PQ-only signature", tc.hybrid)
		}

		// Cryptographic stripping: PQ half of hybrid sig must NOT verify under standalone scheme
		pqOnlyPub, err := NewPublicKey(tc.standalone, pub.Bytes()[32:])
		if err != nil {
			t.Fatal(err)
		}
		if pqOnlyPub.Verify(msg, sig[64:]) {
			t.Fatalf("%s PQ signature half verified under standalone %s (stripping violation)", tc.hybrid, tc.standalone)
		}

		// Standalone PQ sig padded with 64 bytes must NOT verify under hybrid scheme
		stPriv, err := NewKeyFromSeed(tc.standalone, seed)
		if err != nil {
			t.Fatal(err)
		}
		defer stPriv.Zeroize()
		stSig, err := stPriv.SignDeterministic(msg)
		if err != nil {
			t.Fatal(err)
		}
		forgedHybrid := append(make([]byte, 64), stSig...)
		if pub.Verify(msg, forgedHybrid) {
			t.Fatalf("%s accepted padded standalone signature", tc.hybrid)
		}

		// Non-canonical Ed25519 scalar S + L must be rejected
		nonCanonEd := append([]byte(nil), sig...)
		addEd25519LToS(nonCanonEd)
		if pub.Verify(msg, nonCanonEd) {
			t.Fatalf("%s accepted non-canonical Ed25519 S+L signature", tc.hybrid)
		}

		// Non-canonical F_251 bytes in Hybrid128f PQ half
		if tc.is128f {
			for _, f := range []struct {
				off int
				val byte
			}{
				{64 + 96, 253},
				{64 + 1608, 251},
				{64 + 1626, 255},
			} {
				badF251 := append([]byte(nil), sig...)
				badF251[f.off] = f.val
				if pub.Verify(msg, badF251) {
					t.Fatalf("%s accepted non-canonical F_251 byte %d at offset %d", tc.hybrid, f.val, f.off)
				}
			}
			badHybPkBytes := pub.Bytes()
			badHybPkBytes[64] = 253
			badHybPk, err := NewPublicKey(tc.hybrid, badHybPkBytes)
			if err != nil {
				t.Fatal(err)
			}
			if badHybPk.Verify(msg, sig) {
				t.Fatalf("%s accepted non-canonical F_251 byte in PQ PK half", tc.hybrid)
			}
		}
	}
}

func TestConcurrentStressAllSchemes(t *testing.T) {
	const goroutines = 8
	const itersPerGoroutine = 2

	// Pre-create shared keys per scheme to stress concurrent reads alongside per-goroutine keys.
	sharedPubs := make([]PublicKey, len(allSchemes))
	sharedPrivs := make([]PrivateKey, len(allSchemes))
	for i, scheme := range allSchemes {
		pub, priv, err := GenerateKey(scheme, rand.Reader)
		if err != nil {
			t.Fatalf("%s GenerateKey: %v", scheme, err)
		}
		sharedPubs[i] = pub
		sharedPrivs[i] = priv
	}
	defer func() {
		for _, priv := range sharedPrivs {
			priv.Zeroize()
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*len(allSchemes)*itersPerGoroutine*2)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for iter := 0; iter < itersPerGoroutine; iter++ {
				for sIdx, scheme := range allSchemes {
					msg := []byte{byte(gid), byte(iter), byte(sIdx), 0x42, 0x99}

					// 1. Concurrent signing & verification using shared keypair
					sigShared, err := sharedPrivs[sIdx].Sign(rand.Reader, msg, nil)
					if err != nil {
						errCh <- err
						return
					}
					if !sharedPubs[sIdx].Verify(msg, sigShared) {
						errCh <- errors.New("shared concurrent verify failed for " + scheme.String())
						return
					}
					badSig := append([]byte(nil), sigShared...)
					badSig[len(badSig)-1] ^= 0x01
					if sharedPubs[sIdx].Verify(msg, badSig) {
						errCh <- errors.New("shared concurrent verify accepted tampered sig for " + scheme.String())
						return
					}

					// 2. Concurrent fresh keygen + deterministic sign + verify + zeroize
					var seed [SeedSize]byte
					for b := range seed {
						seed[b] = byte((gid*37 + iter*13 + sIdx*7 + b) & 0xff)
					}
					priv, err := NewKeyFromSeed(scheme, seed[:])
					if err != nil {
						errCh <- err
						return
					}
					pub := priv.PublicKey()
					sigLocal, err := priv.SignDeterministic(msg)
					if err != nil {
						priv.Zeroize()
						errCh <- err
						return
					}
					if !pub.Verify(msg, sigLocal) {
						priv.Zeroize()
						errCh <- errors.New("local concurrent verify failed for " + scheme.String())
						return
					}
					priv.Zeroize()
				}
			}
		}(g)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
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
