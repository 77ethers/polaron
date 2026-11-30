# Polaron

**Non-lattice, trapdoor-free post-quantum signatures inspired by anisotropic electron-polaron transport in defect-doped crystals.**

> **Status:** `v0.2-experimental` — **Phase 1 & Phase 2 Complete:** formal [`SPEC.md`](./SPEC.md) covering **`Polaron-128f`** ($\mathbb{F}_{251}$), **`Polaron-128s`** (Pauli $\mathbb{F}_2$ / $\text{GF}(2^{136})$), and built-in **`Ed25519 + Polaron-128f / Polaron-128s` Hybrid Composites**, with zero-dependency Python references, deterministic JSON KATs, a **constant-time C99 + x86_64 SIMD core (`libpolaron`)** verified bit-for-bit against Python, and automated **Valgrind `ctgrind` taint + `dudect` timing side-channel CI**. See [`SECURITY.md`](./SECURITY.md) before any real-world deployment.

---

## Why Polaron Exists

Today’s practical NIST post-quantum standards (`ML-KEM`, `ML-DSA`, `Falcon`) lean heavily on **structured lattices**, while the only non-lattice NIST signature standard (`SLH-DSA`) produces 7.8–49 KB signatures.

**Polaron** provides:
1. **A clean, `libsodium`-simple non-lattice alternative:** Zero-dependency C99 core (`libpolaron`), 32-byte seed private keys, **64–88 byte public keys** (15–20× smaller than ML-DSA-44, 10–14× smaller than Falcon-512), and **3,955–4,363 byte signatures** (~2× smaller than SLH-DSA).
2. **Built-in zero-dependency Hybrid Composites:** Drop-in `Ed25519 + Polaron-128f` (`120 B PK`, `4,427 B Sig`) and `Ed25519 + Polaron-128s` (`96 B PK`, `4,019 B Sig`) combining standalone constant-time RFC 8032 Ed25519 with Polaron under non-separable, domain-separated, PK-bound signing.
3. **Honest mathematical foundations & verified constant-time hygiene:** Both conservative profiles (`Polaron-128f` over $\mathbb{F}_{251^{17}}$ and `Polaron-128s` over $\text{GF}(2^{136})$) instantiate **unstructured Multivariate Quadratic (MQ) + VOLE-in-the-Head (VOLEitH)** (same family as NIST Round 2 candidate MQOM)—zero hidden periodicity (immune to Shor), zero algebraic trapdoors (immune to Rainbow-style MinRank breaks), and **0-leak Valgrind `ctgrind` + `dudect` CI** across both `gcc -O3` and `clang -O3`.
4. **An intuitive condensed-matter mental model + open research track:** Modeled on localized electrons (polarons) and Pauli-exclusion occupancy altering directional conductivity in disordered crystals—including a planned research track & public cryptanalysis challenge suite exploring **aperiodic quasicrystal coupling tensors**.

---

## Measured Benchmarks (x86_64 Intel Xeon @ 2.3 GHz)

| Parameter Set & Implementation | SK | PK | Signature | KeyGen | Sign | Verify | Soundness / Security |
|---|---:|---:|---:|---:|---:|---:|---|
| `Polaron-128f` Python 3.12 Ref (`reference_py/`) | 32 B | **88 B** | **4,363 B** | 24.3 ms | 536.6 ms | 373.4 ms | 133.9 bits (1-shot) |
| `Polaron-128f` Portable C99 (`SIMD=portable`, oblivious CT) | **32 B** | **88 B** | **4,363 B** | **0.55 ms** | **16.50 ms** | **11.97 ms** | **133.9 bits (1-shot)** |
| **`Polaron-128f` AVX2 C99 (pure FIPS-202, oblivious CT, `clang -O3`)** | **32 B** | **88 B** | **4,363 B** | **0.53 ms** | **5.03 ms** | **4.59 ms** | **133.9 bits (1-shot)** |
| `Polaron-128s` Portable C99 (`SIMD=portable`, bitsliced AES) | **32 B** | **64 B** | **3,955 B** | 64.9 ms | 177.3 ms | 114.6 ms | **134.4 bits (1-shot)** |
| **`Polaron-128s` SIMD C99 (AES-NI + PCLMUL + AVX2, `clang -O3`)** | **32 B** | **64 B** | **3,955 B** | **0.49 ms** | **3.13–3.83 ms** | **2.44–3.18 ms** | **134.4 bits (1-shot)** |
| **`Ed25519 + Polaron-128f` Hybrid (`clang -O3`, AVX2)** | **32 B** | **120 B** | **4,427 B** | **0.72 ms** | **5.85–6.06 ms** | **5.20–5.31 ms** | **Ed25519 + 133.9-bit PQ** |
| **`Ed25519 + Polaron-128s` Hybrid (`clang -O3`, SIMD)** | **32 B** | **96 B** | **4,019 B** | **0.74 ms** | **4.52–4.89 ms** | **3.03–3.90 ms** | **Ed25519 + 134.4-bit PQ** |

*Phase 2 primitives & side-channel verification (`c/tests/test_simd`, `test_hybrid`, `test_ctgrind`, `test_dudect`):*
- **4-Way Keccak-f[1600] (AVX2):** `0.14–0.16 µs/lane` (~3.9× over fast unrolled scalar; ~10× over Phase 1 baseline)
- **$\mathbb{F}_{251}$ Crystal Dot-Product & Oblivious Compaction (AVX2):** `dot_u8_x4(1596)` `0.32 µs` (4.3×); `compact_lt251_136` 0 vs 30 rejections `max|t| = 1.62` (`7,739 vs 7,738 cyc`)
- **AES-128-CTR PRG (AES-NI / full-bitsliced C99 fallback):** `2.1–2.6 GB/s` (FIPS-197 Appendix B & C.1 verified)
- **$\text{GF}(2^{136})$ Arithmetic (PCLMULQDQ / constant-time C99 fallback):** `0.55–0.58 ms` for 32,640 muls (10.2× over portable)
- **Built-In RFC 8032 Ed25519 (portable 10-limb C99, zero deps):** `0.20 ms KeyGen / 0.20 ms Sign / 0.41 ms Verify` (RFC 8032 §7.1 verified)
- **Side-Channel Verification:** Valgrind **`ctgrind` `0 errors / 0 contexts`** (both `gcc -O3` & `clang -O3`, SIMD + portable) and **`dudect` Welch's t-test** passing all 12 primitive & full-scheme checks (`max|t| <= 3.76`, `--selftest` `|t| > 2000`).

*Cross-language verification:* `c/tests/test_polaron` (`Polaron-128f`), `c/tests/test_polaron128s` (`Polaron-128s`), and `c/tests/test_hybrid` (`Ed25519 + Polaron-128f/128s`) verify 100% **bit-for-bit identical** public keys and signatures against `test_vectors/polaron128f_kat.json`, `test_vectors/polaron128s_kat.json`, and `test_vectors/polaron_hybrid_kat.json` across **both** runtime-dispatched x86_64 SIMD and portable C99 fallback paths.

---

## Quickstart

### Build & Run Constant-Time C99 Core, KATs & Side-Channel Verification
```bash
# Default: auto-detects x86_64 SIMD (AVX2 / AES-NI / PCLMULQDQ) with runtime CPUID fallback
make -C c test

# Force strict portable C99 (zero SIMD intrinsics, for non-x86_64 or portable audits)
make -C c clean && make -C c SIMD=portable test

# Run Valgrind ctgrind constant-time taint verification (requires valgrind)
make -C c test-ctgrind

# Run Welch's t-test (dudect) statistical timing side-channel suite (use DUDECT_FLAGS="--thorough" for deep audits)
make -C c test-dudect
```

### Minimal C99 API (`c/include/polaron.h`)
```c
#include "polaron.h"

/* Recommended: Ed25519 + Polaron-128s Hybrid Composite (96 B PK, 4,019 B Sig) */
uint8_t pk_h[POLARON_HYBRID_128S_PK_BYTES], sk_h[POLARON_HYBRID_128S_SK_BYTES];
uint8_t sig_h[POLARON_HYBRID_128S_SIG_BYTES];
polaron_hybrid_128s_keygen_seed(pk_h, sk_h, csprng_seed_32b);
polaron_hybrid_128s_sign_hedged(sig_h, msg, msg_len, sk_h, csprng_opt_rand_32b);
int ok_h = polaron_hybrid_128s_verify(sig_h, msg, msg_len, pk_h); /* 0 = BOTH VALID */

/* Standalone profiles also available: polaron_hybrid_128f_*, polaron128f_*, polaron128s_* */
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
├── .github/workflows/ci.yml       # CI: gcc/clang × SIMD/portable, KATs, ctgrind, dudect, red-team
├── README.md
├── SPEC.md                        # Byte-exact normative specification (v0.2: 128f, 128s, hybrids)
├── SECURITY.md                    # Threat model, side-channel guarantees, hybrid guidance
├── LICENSE-MIT / LICENSE-APACHE   # Dual open-source license
├── docs/
│   └── EXPLAINER_VIDEO_SCRIPT.md  # Full 22-minute fundamentals-to-silicon explainer script
├── c/                             # Zero-dependency constant-time C99 core (libpolaron)
│   ├── Makefile                   # Per-TU SIMD, portable, test-ctgrind & test-dudect targets
│   ├── include/polaron.h          # Public 3-function C ABI (128f, 128s, Ed25519+Polaron hybrids)
│   ├── src/ct_verify.h            # Zero-cost CT compiler barriers & optional ctgrind annotations
│   ├── src/cpu_features.{h,c}     # Runtime CPUID feature detection (AVX2/AES-NI/PCLMULQDQ)
│   ├── src/keccak.{h,c}           # Fast unrolled FIPS-202 SHA3-256 & SHAKE256
│   ├── src/keccak_x4.{h,c}        # 4-way FIPS-202 sponge + AVX2 permutation (keccak_x4_avx2.c)
│   ├── src/polaron_arith.{h,c}    # Constant-time F_251 dot, leaf acc & oblivious compaction (+ AVX2)
│   ├── src/aes128.{h,c}           # Constant-time full-bitsliced AES-128 (+ AES-NI)
│   ├── src/gf2_136.{h,c}          # Constant-time GF(2^136) arithmetic (+ PCLMULQDQ)
│   ├── src/sha512.{h,c}           # Standalone FIPS 180-4 SHA-512 in portable C99
│   ├── src/ed25519.{h,c}          # Standalone constant-time RFC 8032 Ed25519 (10-limb F_p)
│   ├── src/polaron128f.c          # Polaron-128f: Barrett + F_{251^17} + oblivious CT VOLEitH
│   ├── src/polaron128s.c          # Polaron-128s: Pauli F_2 + AES-128 MMO + GF(2^136) (+ AVX2)
│   ├── src/polaron_hybrid.c       # Ed25519 + Polaron-128f / Polaron-128s composite wrappers
│   └── tests/
│       ├── test_polaron.c         # Polaron-128f cross-language KAT verifier & benchmark
│       ├── test_polaron128s.c     # Polaron-128s cross-language KAT verifier & benchmark
│       ├── test_hybrid.c          # SHA-512, RFC 8032 Ed25519, hybrid KATs & stripping checks
│       ├── test_simd.c            # SIMD vs portable primitive cross-checks & microbenchmarks
│       ├── test_ctgrind.c         # Valgrind ctgrind constant-time taint suite (SIMD + portable)
│       └── test_dudect.c          # Welch's t-test statistical timing side-channel suite
├── reference_py/
│   ├── polaron_128f.py            # Clean readable Polaron-128f Python reference
│   ├── polaron_128s.py            # Clean readable Polaron-128s Python reference
│   ├── polaron_hybrid.py          # Pure-Python RFC 8032 Ed25519 + Polaron hybrid reference
│   ├── generate_kats.py           # Deterministic Polaron-128f KAT generator
│   ├── generate_kats_128s.py      # Deterministic Polaron-128s KAT generator
│   └── generate_kats_hybrid.py    # Deterministic Hybrid Composite KAT generator
├── research/                      # 3D crystal toy, continuous/linear attack demos, KEM & Pauli F_2
└── test_vectors/
    ├── polaron128f_kat.json       # Verified deterministic Polaron-128f JSON KATs
    ├── polaron128s_kat.json       # Verified deterministic Polaron-128s JSON KATs
    └── polaron_hybrid_kat.json    # Verified deterministic Ed25519 + Polaron-128f/128s JSON KATs
```

---

## Roadmap

- [x] **Phase 1 (Complete):** `SPEC.md`, Python reference, deterministic JSON KATs, zero-dependency constant-time C99 `libpolaron`, bit-for-bit KAT match, and long-form explainer script.
- [x] **Phase 2 (Performance & Security Hardening — Complete):**
  - [x] **Milestone 1 (SIMD Acceleration):** Fast unrolled scalar Keccak + runtime-dispatched **AVX2 4-way Keccak & $\mathbb{F}_{251}$ crystal kernels** (`100% v0.1` KAT-compatible), plus constant-time **AES-NI / bitsliced AES-128** and **PCLMULQDQ / portable $\text{GF}(2^{136})$** primitives.
  - [x] **Milestone 2 (`Polaron-128s`):** $\mathbb{F}_2$ Pauli crystal over $\text{GF}(2^{136})$ with fixed-key AES-128 MMO GGM PRG & streaming AES-CTR crystal (**64 B PK**, **3,955 B sig**, **134.4-bit soundness**, **0.49 ms KeyGen / 3.13–3.83 ms Sign / 2.44–3.18 ms Verify**), Python reference, JSON KATs, and bit-for-bit C99 verification.
  - [x] **Milestone 3 (Hybrid Wrapper):** Built-in zero-dependency constant-time RFC 8032 **Ed25519 + Polaron-128f / Polaron-128s** non-separable PK-bound composite wrappers (**96–120 B PK**, **4,019–4,427 B sig**, **0.72–0.74 ms KeyGen / 4.52–6.06 ms Sign / 3.03–5.31 ms Verify**), normative `SPEC.md` §5, Python reference, JSON KATs, and RFC 8032 / stripping verification.
  - [x] **Milestone 4 (Side-Channel CI):** Zero-cost `-O3` compiler barriers (`ct_verify.h`), AVX2/portable oblivious left-packing compaction (`polaron_compact_lt251_136`), automated **Valgrind `ctgrind` (`0 errors / 0 contexts`)**, and **Welch's t-test (`dudect`)** statistical timing CI across both `gcc` and `clang`.
- [ ] **Phase 3 (Ecosystem Bindings):** Rust `no_std` crate (`signature` traits), Python wheel (`pip install polaron-pqc`), WebAssembly npm package, Go `crypto.Signer`, and PQClean/OpenSSL-3 provider.
- [ ] **Phase 4 (Public Cryptanalysis & Quasicrystal Research):** Reproducible algebraic security estimator (`Hybrid F4/XL/Crossbred`), ePrint QROM paper, and `/challenges/` scaled-down crystal puzzles + aperiodic quasicrystal tensor research track.

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
