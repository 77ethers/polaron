# Polaron Go Bindings (`crypto.Signer`)

Zero-dependency Go package wrapping the constant-time C99 + x86_64 SIMD `libpolaron` core and implementing Go's standard library [`crypto.Signer`](https://pkg.go.dev/crypto#Signer) interface for all four Polaron profiles (`Polaron128f`, `Polaron128s`, `Hybrid128f`, `Hybrid128s`).

## Install & Test (Zero Makefile Needed)

```bash
go get github.com/77ethers/polaron/bindings/go/polaron@v0.2.0

# Or run tests directly in this directory (auto-enables runtime AVX2/AES-NI/PCLMULQDQ on amd64):
go test -v -race ./...
```

## Quickstart

```go
package main

import (
	"crypto"
	"crypto/rand"
	"fmt"

	"github.com/77ethers/polaron/bindings/go/polaron"
)

func main() {
	pub, priv, err := polaron.GenerateKey(polaron.Hybrid128s, rand.Reader)
	if err != nil {
		panic(err)
	}
	defer priv.Zeroize()

	var signer crypto.Signer = priv
	msg := []byte("post-quantum Go crypto.Signer")
	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		panic(err)
	}
	fmt.Println("valid:", pub.Verify(msg, sig))
}
```
