# Polaron

**Non-lattice, trapdoor-free post-quantum signatures inspired by anisotropic electron-polaron transport in defect-doped crystals.**

> **Status:** `v0.2-experimental` — Phase 1 + Phase 2 Milestones 1–2 complete: formal [`SPEC.md`](./SPEC.md) covering both **`Polaron-128f`** ($\mathbb{F}_{251}$) and **`Polaron-128s`** (Pauli $\mathbb{F}_2$ / $\text{GF}(2^{136})$), zero-dependency Python references, deterministic JSON KATs, and a **constant-time C99 + x86_64 SIMD core (`libpolaron`)** verified bit-for-bit against Python. See [`SECURITY.md`](./SECURITY.md) before any real-world deployment.

---

## Why Polaron Exists

Today’s practical NIST post-quantum standards (`ML-KEM`, `ML-DSA`, `Falcon`) lean heavily on **structured lattices**, while the only non-lattice NIST signature standard (`SLH-DSA`) produces 7.8–49 KB signatures.

**Polaron** provides:
1. **A clean, `libsodium`-simple non-lattice alternative:** Zero-dependency C99 core (`libpolaron`), 32-byte seed private keys, **64–88 byte public keys** (15–20× smaller than ML-DSA-44, 10–14× smaller than Falcon-512), and **3,955–4,363 byte signatures** (~2× smaller than SLH-DSA).
2. **Honest mathematical foundations:** Both conservative profiles (`Polaron-128f` over $\mathbb{F}_{251^{17}}$ and `Polaron-128s` over $\text{GF}(2^{136})$) instantiate **unstructured Multivariate Quadratic (MQ) + VOLE-in-the-Head (VOLEitH)** (same family as NIST Round 2 candidate MQOM)—zero hidden periodicity (immune to Shor) and zero algebraic trapdoors (immune to Rainbow-style MinRank breaks).
3. **An intuitive condensed-matter mental model + open research track:** Modeled on localized electrons (polarons) and Pauli-exclusion occupancy altering directional conductivity in disordered crystals—including a planned research track & public cryptanalysis challenge suite exploring **aperiodic quasicrystal coupling tensors**.

---

## Measured Benchmarks (x86_64 Intel Xeon @ 2.3 GHz)

| Parameter Set & Implementation | SK | PK | Signature | KeyGen | Sign | Verify | Soundness |
|---|---:|---:|---:|---:|---:|---:|---|
| `Polaron-128f` Python 3.12 Ref (`reference_py/`) | 32 B | **88 B** | **4,363 B** | 24.3 ms | 536.6 ms | 373.4 ms | 133.9 bits (1-shot) |
| `Polaron-128f` Portable C99 (`SIMD=portable`, `-O3`) | **32 B** | **88 B** | **4,363 B** | **0.47 ms** | **11.16 ms** | **10.32 ms** | **133.9 bits (1-shot)** |
| **`Polaron-128f` AVX2 C99 (pure FIPS-202, `clang -O3`)** | **32 B** | **88 B** | **4,363 B** | **0.47 ms** | **4.13 ms** | **4.08 ms** | **133.9 bits (1-shot)** |
| `Polaron-128s` Portable C99 (`SIMD=portable`, zero-table bitsliced AES) | **32 B** | **64 B** | **3,955 B** | 59.5 ms | 170.8 ms | 104.2 ms | **134.4 bits (1-shot)** |
| **`Polaron-128s` SIMD C99 (AES-NI + PCLMULQDQ + AVX2, `clang -O3`)** | **32 B** | **64 B** | **3,955 B** | **0.49 ms** | **3.13 ms** | **2.44 ms** | **134.4 bits (1-shot)** |

*Phase 2 SIMD primitives (`c/tests/test_simd`, Intel Xeon @ 2.3 GHz):*
- **4-Way Keccak-f[1600] (AVX2):** `0.140 µs/lane` (3.77× over fast unrolled scalar; ~10× over Phase 1 baseline)
- **$\mathbb{F}_{251}$ Crystal Dot-Product (`dot_u8_x4`, AVX2):** `0.317 µs` for 4×1,596 MACs (up to 4.17× over scalar)
- **AES-128-CTR PRG (AES-NI / full-bitsliced C99 fallback):** `2.1–2.6 GB/s` (FIPS-197 Appendix B & C.1 verified)
- **$\text{GF}(2^{136})$ Arithmetic (PCLMULQDQ / constant-time C99 fallback):** `0.550 ms` for 32,640 muls (9.7× over portable)

*Cross-language verification:* `c/tests/test_polaron` (`Polaron-128f`) and `c/tests/test_polaron128s` (`Polaron-128s`) verify 100% **bit-for-bit identical** public keys and signatures against `test_vectors/polaron128f_kat.json` and `test_vectors/polaron128s_kat.json` across **both** runtime-dispatched x86_64 SIMD and portable C99 fallback paths.

---

## Quickstart

### Build & Run Constant-Time C99 Core + SIMD & KAT Verification
```bash
# Default: auto-detects x86_64 SIMD (AVX2 / AES-NI / PCLMULQDQ) with runtime CPUID fallback
make -C c test

# Force strict portable C99 (zero SIMD intrinsics, for non-x86_64 or portable audits)
make -C c clean && make -C c SIMD=portable test
```

### Minimal C99 API (`c/include/polaron.h`)
```c
#include "polaron.h"

/* Polaron-128f (F_251, pure FIPS-202: 88 B PK, 4,363 B Sig) */
uint8_t pk_f[POLARON128F_PK_BYTES], sk_f[POLARON128F_SK_BYTES], sig_f[POLARON128F_SIG_BYTES];
polaron128f_keygen_seed(pk_f, sk_f, csprng_seed_32b);
polaron128f_sign_hedged(sig_f, msg, msg_len, sk_f, csprng_opt_rand_32b);
int ok_f = polaron128f_verify(sig_f, msg, msg_len, pk_f); /* 0 = VALID */

/* Polaron-128s (Pauli F_2 / GF(2^136), AES-128 PRG: 64 B PK, 3,955 B Sig) */
uint8_t pk_s[POLARON128S_PK_BYTES], sk_s[POLARON128S_SK_BYTES], sig_s[POLARON128S_SIG_BYTES];
polaron128s_keygen_seed(pk_s, sk_s, csprng_seed_32b);
polaron128s_sign_hedged(sig_s, msg, msg_len, sk_s, csprng_opt_rand_32b);
int ok_s = polaron128s_verify(sig_s, msg, msg_len, pk_s); /* 0 = VALID */
```

### Run Research Simulations & Red-Team Attack Demos
```bash
python3 research/experiments.py
python3 research/benchmark_v2.py
```

---

## Repository Structure

```text
polaron/
├── .github/workflows/ci.yml       # CI: C99 (gcc + clang × SIMD + portable), KATs, red-team suite
├── README.md
├── SPEC.md                        # Byte-exact normative specification (v0.2: 128f + 128s)
├── SECURITY.md                    # Threat model, side-channel guarantees, hybrid warning
├── LICENSE-MIT / LICENSE-APACHE   # Dual open-source license
├── docs/
│   └── EXPLAINER_VIDEO_SCRIPT.md  # Full 22-minute fundamentals-to-silicon explainer script
├── c/                             # Zero-dependency constant-time C99 core (libpolaron)
│   ├── Makefile                   # Per-TU x86_64 SIMD + SIMD=portable build targets
│   ├── include/polaron.h          # Public 3-function C ABI (Polaron-128f & Polaron-128s)
│   ├── src/cpu_features.{h,c}     # Runtime CPUID feature detection (AVX2/AES-NI/PCLMULQDQ)
│   ├── src/keccak.{h,c}           # Fast unrolled FIPS-202 SHA3-256 & SHAKE256
│   ├── src/keccak_x4.{h,c}        # 4-way FIPS-202 sponge + AVX2 permutation (keccak_x4_avx2.c)
│   ├── src/polaron_arith.{h,c}    # Constant-time F_251 dot-product & leaf kernels (+ AVX2)
│   ├── src/aes128.{h,c}           # Constant-time full-bitsliced AES-128 (+ AES-NI)
│   ├── src/gf2_136.{h,c}          # Constant-time GF(2^136) arithmetic (+ PCLMULQDQ)
│   ├── src/polaron128f.c          # Polaron-128f: Barrett + F_{251^17} + 4-way VOLEitH
│   ├── src/polaron128s.c          # Polaron-128s: Pauli F_2 + AES-128 MMO + GF(2^136) (+ AVX2)
│   └── tests/
│       ├── test_polaron.c         # Polaron-128f cross-language KAT verifier & benchmark
│       ├── test_polaron128s.c     # Polaron-128s cross-language KAT verifier & benchmark
│       └── test_simd.c            # SIMD vs portable primitive cross-checks & microbenchmarks
├── reference_py/
│   ├── polaron_128f.py            # Clean readable Polaron-128f Python reference
│   ├── polaron_128s.py            # Clean readable Polaron-128s Python reference
│   ├── generate_kats.py           # Deterministic Polaron-128f KAT generator
│   └── generate_kats_128s.py      # Deterministic Polaron-128s KAT generator
├── research/                      # 3D crystal toy, continuous/linear attack demos, KEM & Pauli F_2
└── test_vectors/
    ├── polaron128f_kat.json       # Verified deterministic Polaron-128f JSON KATs
    └── polaron128s_kat.json       # Verified deterministic Polaron-128s JSON KATs
```

---

## Roadmap

- [x] **Phase 1 (Complete):** `SPEC.md`, Python reference, deterministic JSON KATs, zero-dependency constant-time C99 `libpolaron`, bit-for-bit KAT match, and long-form explainer script.
- [ ] **Phase 2 (Performance & Security Hardening — In Progress):**
  - [x] **Milestone 1 (SIMD Acceleration):** Fast unrolled scalar Keccak + runtime-dispatched **AVX2 4-way Keccak & $\mathbb{F}_{251}$ crystal kernels** (`4.13 ms` Sign / `4.08 ms` Verify, 100% `v0.1` KAT-compatible), plus constant-time **AES-NI / bitsliced AES-128** and **PCLMULQDQ / portable $\text{GF}(2^{136})$** primitives.
  - [x] **Milestone 2 (`Polaron-128s`):** $\mathbb{F}_2$ Pauli crystal over $\text{GF}(2^{136})$ with fixed-key AES-128 MMO GGM PRG & streaming AES-CTR crystal (**64 B PK**, **3,955 B sig**, **134.4-bit soundness**, **0.49 ms KeyGen / 3.13 ms Sign / 2.44 ms Verify**), Python reference, JSON KATs, and bit-for-bit C99 verification.
  - [ ] **Milestone 3 (Hybrid Wrapper):** Built-in zero-dependency `Ed25519 + Polaron-128f` / `Polaron-128s` composite wrapper.
  - [ ] **Milestone 4 (Side-Channel CI):** `ctgrind` (Valgrind taint verification) + `dudect` timing CI.
- [ ] **Phase 3 (Ecosystem Bindings):** Rust `no_std` crate (`signature` traits), Python wheel (`pip install polaron-pqc`), WebAssembly npm package, Go `crypto.Signer`, and PQClean/OpenSSL-3 provider.
- [ ] **Phase 4 (Public Cryptanalysis & Quasicrystal Research):** Reproducible algebraic security estimator (`Hybrid F4/XL/Crossbred`), ePrint QROM paper, and `/challenges/` scaled-down crystal puzzles + aperiodic quasicrystal tensor research track.

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
