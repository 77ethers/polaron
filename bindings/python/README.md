# `polaron-pqc` — Native Python Bindings for Polaron

Zero-dependency native CPython C-API extension wrapping the constant-time C99 + x86_64 SIMD `libpolaron` core with automatic GIL release (`Py_BEGIN_ALLOW_THREADS`).

## Quickstart

```python
import polaron_pqc

# Default recommended profile: Ed25519 + Polaron-128s Hybrid (96 B PK, 4,019 B Sig)
pk, sk = polaron_pqc.keygen()
sig = polaron_pqc.sign(sk, b"post-quantum world")
assert polaron_pqc.verify(pk, b"post-quantum world", sig)

# Standalone & alternate hybrid profiles:
# polaron_pqc.Polaron128f, polaron_pqc.Polaron128s,
# polaron_pqc.Hybrid128f,  polaron_pqc.Hybrid128s
```
