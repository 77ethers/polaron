// Package polaron provides constant-time Go bindings for the libpolaron
// post-quantum signature core (Polaron-128f, Polaron-128s, and built-in
// Ed25519+Polaron hybrid composites) implementing standard library crypto.Signer.
package polaron

/*
#cgo CFLAGS: -std=c99 -O3 -I${SRCDIR}/c_core/include -I${SRCDIR}/c_core/src
#cgo !amd64 CFLAGS: -DPOLARON_NO_SIMD
#include "polaron.h"
*/
import "C"

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"unsafe"
)

// Scheme identifies one of the four normative Polaron signature parameter sets.
type Scheme uint8

const (
	// Polaron128f is standalone Polaron-128f (F_251, pure FIPS-202): 32 B SK, 88 B PK, 4,363 B sig.
	Polaron128f Scheme = iota
	// Polaron128s is standalone Polaron-128s (Pauli F_2 / GF(2^136)): 32 B SK, 64 B PK, 3,955 B sig.
	Polaron128s
	// Hybrid128f is Ed25519 + Polaron-128f composite: 32 B SK, 120 B PK, 4,427 B sig.
	Hybrid128f
	// Hybrid128s is Ed25519 + Polaron-128s composite (Recommended): 32 B SK, 96 B PK, 4,019 B sig.
	Hybrid128s
)

const (
	SeedSize = 32

	Polaron128fPublicKeySize = int(C.POLARON128F_PK_BYTES)
	Polaron128fSignatureSize = int(C.POLARON128F_SIG_BYTES)

	Polaron128sPublicKeySize = int(C.POLARON128S_PK_BYTES)
	Polaron128sSignatureSize = int(C.POLARON128S_SIG_BYTES)

	Hybrid128fPublicKeySize = int(C.POLARON_HYBRID_128F_PK_BYTES)
	Hybrid128fSignatureSize = int(C.POLARON_HYBRID_128F_SIG_BYTES)

	Hybrid128sPublicKeySize = int(C.POLARON_HYBRID_128S_PK_BYTES)
	Hybrid128sSignatureSize = int(C.POLARON_HYBRID_128S_SIG_BYTES)
)

var (
	ErrInvalidScheme     = errors.New("polaron: unknown signature scheme")
	ErrInvalidSeedSize   = errors.New("polaron: seed must be exactly 32 bytes")
	ErrInvalidPublicKey  = errors.New("polaron: invalid public key length")
	ErrPrehashedNotAllow = errors.New("polaron: cannot sign pre-hashed message (pass crypto.Hash(0))")
	ErrInternal          = errors.New("polaron: internal C library error")
)

// String returns the canonical algorithm identifier.
func (s Scheme) String() string {
	switch s {
	case Polaron128f:
		return "Polaron-128f"
	case Polaron128s:
		return "Polaron-128s"
	case Hybrid128f:
		return "Ed25519+Polaron-128f"
	case Hybrid128s:
		return "Ed25519+Polaron-128s"
	default:
		return fmt.Sprintf("UnknownScheme(%d)", s)
	}
}

// PublicKeySize returns the fixed public key byte length for scheme s.
func (s Scheme) PublicKeySize() int {
	switch s {
	case Polaron128f:
		return Polaron128fPublicKeySize
	case Polaron128s:
		return Polaron128sPublicKeySize
	case Hybrid128f:
		return Hybrid128fPublicKeySize
	case Hybrid128s:
		return Hybrid128sPublicKeySize
	default:
		return 0
	}
}

// SignatureSize returns the fixed signature byte length for scheme s.
func (s Scheme) SignatureSize() int {
	switch s {
	case Polaron128f:
		return Polaron128fSignatureSize
	case Polaron128s:
		return Polaron128sSignatureSize
	case Hybrid128f:
		return Hybrid128fSignatureSize
	case Hybrid128s:
		return Hybrid128sSignatureSize
	default:
		return 0
	}
}

// PublicKey holds a Polaron verifying key and its associated scheme.
type PublicKey struct {
	scheme Scheme
	bytes  []byte
}

// PrivateKey holds a compact 32-byte Polaron signing seed and its cached public key.
// It implements Go's standard library crypto.Signer interface.
type PrivateKey struct {
	scheme Scheme
	seed   []byte
	pub    []byte
}

// Compile-time assertions that PrivateKey satisfies crypto.Signer.
var (
	_ crypto.Signer = (*PrivateKey)(nil)
	_ crypto.Signer = PrivateKey{}
)

// NewPublicKey validates and copies raw public key bytes for the given scheme.
func NewPublicKey(scheme Scheme, raw []byte) (PublicKey, error) {
	pkLen := scheme.PublicKeySize()
	if pkLen == 0 {
		return PublicKey{}, ErrInvalidScheme
	}
	if len(raw) != pkLen {
		return PublicKey{}, ErrInvalidPublicKey
	}
	cp := make([]byte, pkLen)
	copy(cp, raw)
	return PublicKey{scheme: scheme, bytes: cp}, nil
}

// Scheme returns the parameter set of this public key.
func (pub PublicKey) Scheme() Scheme { return pub.scheme }

// Bytes returns a defensive copy of the raw public key bytes.
func (pub PublicKey) Bytes() []byte {
	out := make([]byte, len(pub.bytes))
	copy(out, pub.bytes)
	return out
}

// Equal reports whether x is a PublicKey with the same scheme and key bytes.
func (pub PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(PublicKey)
	if !ok {
		if ptr, ok2 := x.(*PublicKey); ok2 && ptr != nil {
			other = *ptr
		} else {
			return false
		}
	}
	return pub.scheme == other.scheme && subtle.ConstantTimeCompare(pub.bytes, other.bytes) == 1
}

// Verify checks whether sig is a valid signature of message under pub.
func (pub PublicKey) Verify(message, sig []byte) bool {
	if len(pub.bytes) != pub.scheme.PublicKeySize() || len(sig) != pub.scheme.SignatureSize() {
		return false
	}
	var msgPtr *C.uint8_t
	if len(message) > 0 {
		msgPtr = (*C.uint8_t)(unsafe.Pointer(&message[0]))
	}
	sigPtr := (*C.uint8_t)(unsafe.Pointer(&sig[0]))
	pkPtr := (*C.uint8_t)(unsafe.Pointer(&pub.bytes[0]))
	msgLen := C.size_t(len(message))

	var rc C.int
	switch pub.scheme {
	case Polaron128f:
		rc = C.polaron128f_verify(sigPtr, msgPtr, msgLen, pkPtr)
	case Polaron128s:
		rc = C.polaron128s_verify(sigPtr, msgPtr, msgLen, pkPtr)
	case Hybrid128f:
		rc = C.polaron_hybrid_128f_verify(sigPtr, msgPtr, msgLen, pkPtr)
	case Hybrid128s:
		rc = C.polaron_hybrid_128s_verify(sigPtr, msgPtr, msgLen, pkPtr)
	default:
		return false
	}
	return rc == 0
}

// GenerateKey generates a fresh keypair for scheme using rand (or crypto/rand.Reader if nil).
func GenerateKey(scheme Scheme, rand io.Reader) (PublicKey, PrivateKey, error) {
	if rand == nil {
		rand = cryptorand.Reader
	}
	var seed [SeedSize]byte
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return PublicKey{}, PrivateKey{}, err
	}
	defer zeroizeBytes(seed[:])
	priv, err := NewKeyFromSeed(scheme, seed[:])
	if err != nil {
		return PublicKey{}, PrivateKey{}, err
	}
	return priv.PublicKey(), priv, nil
}

// NewKeyFromSeed deterministically derives a PrivateKey (and its PublicKey) from a 32-byte seed.
func NewKeyFromSeed(scheme Scheme, seed []byte) (PrivateKey, error) {
	pkLen := scheme.PublicKeySize()
	if pkLen == 0 {
		return PrivateKey{}, ErrInvalidScheme
	}
	if len(seed) != SeedSize {
		return PrivateKey{}, ErrInvalidSeedSize
	}

	skBuf := make([]byte, SeedSize)
	pkBuf := make([]byte, pkLen)
	seedPtr := (*C.uint8_t)(unsafe.Pointer(&seed[0]))
	skPtr := (*C.uint8_t)(unsafe.Pointer(&skBuf[0]))
	pkPtr := (*C.uint8_t)(unsafe.Pointer(&pkBuf[0]))

	var rc C.int
	switch scheme {
	case Polaron128f:
		rc = C.polaron128f_keygen_seed(pkPtr, skPtr, seedPtr)
	case Polaron128s:
		rc = C.polaron128s_keygen_seed(pkPtr, skPtr, seedPtr)
	case Hybrid128f:
		rc = C.polaron_hybrid_128f_keygen_seed(pkPtr, skPtr, seedPtr)
	case Hybrid128s:
		rc = C.polaron_hybrid_128s_keygen_seed(pkPtr, skPtr, seedPtr)
	default:
		return PrivateKey{}, ErrInvalidScheme
	}
	if rc != 0 {
		zeroizeBytes(skBuf)
		return PrivateKey{}, ErrInternal
	}
	return PrivateKey{scheme: scheme, seed: skBuf, pub: pkBuf}, nil
}

// Scheme returns the parameter set of this private key.
func (priv PrivateKey) Scheme() Scheme { return priv.scheme }

// PublicKey returns the typed PublicKey corresponding to priv.
func (priv PrivateKey) PublicKey() PublicKey {
	cp := make([]byte, len(priv.pub))
	copy(cp, priv.pub)
	return PublicKey{scheme: priv.scheme, bytes: cp}
}

// Public implements crypto.Signer, returning the corresponding PublicKey.
func (priv PrivateKey) Public() crypto.PublicKey {
	return priv.PublicKey()
}

// Seed returns a copy of the 32-byte secret seed.
func (priv PrivateKey) Seed() []byte {
	out := make([]byte, len(priv.seed))
	copy(out, priv.seed)
	return out
}

// Equal reports whether x is a PrivateKey with identical scheme and secret seed.
func (priv PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(PrivateKey)
	if !ok {
		if ptr, ok2 := x.(*PrivateKey); ok2 && ptr != nil {
			other = *ptr
		} else {
			return false
		}
	}
	return priv.scheme == other.scheme && subtle.ConstantTimeCompare(priv.seed, other.seed) == 1
}

// Zeroize overwrites the secret seed bytes in memory using C99 polaron_zeroize.
func (priv PrivateKey) Zeroize() {
	zeroizeBytes(priv.seed)
}

// Sign implements crypto.Signer. Polaron signs full messages directly, so opts
// must be nil or have opts.HashFunc() == crypto.Hash(0). Hedging randomness is
// read from rand (or crypto/rand.Reader if nil).
func (priv PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, ErrPrehashedNotAllow
	}
	if rand == nil {
		rand = cryptorand.Reader
	}
	var optRand [32]byte
	if _, err := io.ReadFull(rand, optRand[:]); err != nil {
		return nil, err
	}
	defer zeroizeBytes(optRand[:])
	return priv.SignHedged(message, optRand)
}

// SignHedged signs message using caller-supplied 32-byte hedging randomness optRand.
func (priv PrivateKey) SignHedged(message []byte, optRand [32]byte) ([]byte, error) {
	sigLen := priv.scheme.SignatureSize()
	if sigLen == 0 {
		return nil, ErrInvalidScheme
	}
	if len(priv.seed) != SeedSize {
		return nil, ErrInvalidSeedSize
	}

	sig := make([]byte, sigLen)
	var msgPtr *C.uint8_t
	if len(message) > 0 {
		msgPtr = (*C.uint8_t)(unsafe.Pointer(&message[0]))
	}
	sigPtr := (*C.uint8_t)(unsafe.Pointer(&sig[0]))
	skPtr := (*C.uint8_t)(unsafe.Pointer(&priv.seed[0]))
	randPtr := (*C.uint8_t)(unsafe.Pointer(&optRand[0]))
	msgLen := C.size_t(len(message))

	var rc C.int
	switch priv.scheme {
	case Polaron128f:
		rc = C.polaron128f_sign_hedged(sigPtr, msgPtr, msgLen, skPtr, randPtr)
	case Polaron128s:
		rc = C.polaron128s_sign_hedged(sigPtr, msgPtr, msgLen, skPtr, randPtr)
	case Hybrid128f:
		rc = C.polaron_hybrid_128f_sign_hedged(sigPtr, msgPtr, msgLen, skPtr, randPtr)
	case Hybrid128s:
		rc = C.polaron_hybrid_128s_sign_hedged(sigPtr, msgPtr, msgLen, skPtr, randPtr)
	default:
		return nil, ErrInvalidScheme
	}
	if rc != 0 {
		return nil, ErrInternal
	}
	return sig, nil
}

// SignDeterministic signs message with opt_rand = all zeros (suitable for KATs).
func (priv PrivateKey) SignDeterministic(message []byte) ([]byte, error) {
	var zero [32]byte
	return priv.SignHedged(message, zero)
}

func zeroizeBytes(b []byte) {
	if len(b) > 0 {
		C.polaron_zeroize(unsafe.Pointer(&b[0]), C.size_t(len(b)))
	}
}
