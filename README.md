# Polaron

**Non-lattice, trapdoor-free post-quantum signatures from unstructured MQ + VOLE-in-the-Head: 64-byte public keys, 3.9 KB signatures, constant-time C99, and 28 pure-kernel Lean 4 proofs.**

> **Experimental Research Cryptography (`v0.3-experimental`):** Do not deploy standalone Polaron in production prior to independent third-party audit. For real-world experiments, use the built-in non-separable **Ed25519 + Polaron** hybrid composites. Read [`SECURITY.md`](./SECURITY.md) first.

| | |
|---|---|
| **Specification & Paper** | [`SPEC.md`](./SPEC.md) · [`paper/polaron_eprint.pdf`](./paper/polaron_eprint.pdf) ([LaTeX](./paper/polaron_eprint.tex) / [Markdown](./paper/POLARON_PAPER.md)) |
| **Formal Verification** | [`formal/`](./formal/README.md) — **28 Lean 4 theorems** checked in CI (`0 sorry`, `0 native_decide`, standard axioms only) |
| **Hardening & Side-Channel CI** | **0 Valgrind `ctgrind` leaks** · **`dudect`** $\max\|t\| \le 2.59$ · **ASan/UBSan/TSan + Clang libFuzzer + native ARM64 CI** |
| **Browser Playground** | [`playground/`](./playground/) — live **136 KB zero-libc `polaron.wasm`** workbench + **19-challenge verifier** ([GitHub Pages](https://77ethers.github.io/polaron/)) |
| **Open Cryptanalysis** | [`challenges/`](./challenges/README.md) — **19 scaled MQ & lifted-quasicrystal challenges** + CLI & in-browser verifier |

---

## Why Polaron Exists

Mainstream NIST post-quantum signatures (`ML-DSA`, `FN-DSA`) rely on **structured lattices**, while the hash-based standard (`SLH-DSA`) produces 7.8–49 KB signatures.

**Polaron** targets the gap between them with four concrete engineering and verification guarantees:
1. **Compact non-lattice signatures in zero-dependency C99 (`libpolaron`):** 32-byte seed private keys, **64–88 byte public keys** (15–20× smaller than ML-DSA-44, 10–14× smaller than FN-DSA-512), **3,955–4,363 byte signatures** (~2× smaller than SLH-DSA-128s), and **3.1–3.8 ms signing** on x86_64 (`Polaron-128s` SIMD).
2. **Built-in non-separable Hybrid Composites:** Drop-in `Ed25519 + Polaron-128s` (`96 B PK`, `4,019 B Sig`) and `Ed25519 + Polaron-128f` (`120 B PK`, `4,427 B Sig`) combining standalone RFC 8032 Ed25519 with Polaron under domain-separated, public-key-bound signing (`SPEC.md` §5).
3. **Standard cryptographic grounding + machine-checked proofs:** Both conservative profiles (`Polaron-128f` over $\mathbb{F}_{251^{17}}$ and `Polaron-128s` over $\text{GF}(2^{136})$) reduce directly to **unstructured Multivariate Quadratic (MQ) + VOLE-in-the-Head (VOLEitH)** — the same foundational family as NIST Additional Digital Signature Schemes **Round 3 finalist MQOM** (NIST IR 8610, May 2026). Core C99 Barrett arithmetic (all $2^{32}$ inputs), bit-exact C99 `GF(2^136)` Karatsuba/reduction arithmetic (`gf2_136.c`), VOLEitH completeness/soundness, the hybrid combiner bound, and irreducibility of both extension polynomials are machine-verified in **Lean 4** with zero `sorry` and zero `native_decide`.
4. **Honest open research track on quasicrystal tensors:** Alongside the conservative unstructured profiles, [`research/quasicrystal.py`](./research/quasicrystal.py) documents why raw linear quasicrystal coupling tensors collapse under MinRank while publishing nonlinearly lifted Fibonacci quasicrystal instances in [`challenges/`](./challenges/README.md) for public cryptanalysis.

---

## Measured Benchmarks (x86_64 Intel Xeon @ 2.3 GHz)

| Parameter Set & Implementation | SK | PK | Signature | KeyGen | Sign | Verify | Soundness / Security |
|---|---:|---:|---:|---:|---:|---:|---|
| `Polaron-128f` Python 3.12 Ref (`reference_py/`) | 32 B | **88 B** | **4,363 B** | 24.3 ms | 536.6 ms | 373.4 ms | 133.9 bits (1-shot) |
| `Polaron-128f` Portable C99 (`SIMD=portable`, oblivious CT) | **32 B** | **88 B** | **4,363 B** | **1.35 ms** | **17.03 ms** | **12.75 ms** | **133.9 bits (1-shot)** |
| **`Polaron-128f` AVX2 C99 (pure FIPS-202, oblivious CT, `clang -O3`)** | **32 B** | **88 B** | **4,363 B** | **0.60 ms** | **4.99 ms** | **4.61 ms** | **133.9 bits (1-shot)** |
| `Polaron-128s` Portable C99 (`SIMD=portable`, bitsliced AES) | **32 B** | **64 B** | **3,955 B** | 64.9 ms | 177.3 ms | 114.6 ms | **134.4 bits (1-shot)** |
| **`Polaron-128s` SIMD C99 (AES-NI + PCLMUL + AVX2, `clang -O3`)** | **32 B** | **64 B** | **3,955 B** | **0.49 ms** | **3.13–3.83 ms** | **2.44–3.18 ms** | **134.4 bits (1-shot)** |
| **`Ed25519 + Polaron-128f` Hybrid (`clang -O3`, AVX2)** | **32 B** | **120 B** | **4,427 B** | **0.79 ms** | **6.20 ms** | **5.07 ms** | **Ed25519 + 133.9-bit PQ** |
| **`Ed25519 + Polaron-128s` Hybrid (`clang -O3`, SIMD)** | **32 B** | **96 B** | **4,019 B** | **0.76 ms** | **5.33 ms** | **3.00 ms** | **Ed25519 + 134.4-bit PQ** |

*Phase 2 primitives & side-channel verification (`c/tests/test_simd`, `test_hybrid`, `test_ctgrind`, `test_dudect`):*
- **4-Way Keccak-f[1600] (AVX2):** `0.14–0.17 µs/lane` (~3.7–3.9× over fast unrolled scalar; ~10× over Phase 1 baseline)
- **$\mathbb{F}_{251}$ Crystal Dot-Product & Oblivious Compaction (AVX2):** `dot_u8_x4(1596)` `0.32 µs` (4.4×); `compact_lt251_136` 0 vs 30 rejections `max|t| <= 2.12` (`6,625 vs 6,624 cyc`)
- **AES-128-CTR PRG (AES-NI / full-bitsliced C99 fallback):** `2.1–2.6 GB/s` (FIPS-197 Appendix B & C.1 verified)
- **$\text{GF}(2^{136})$ Arithmetic (PCLMULQDQ / constant-time C99 fallback):** `0.55–0.59 ms` for 32,640 muls (10.3× over portable)
- **Built-In RFC 8032 Ed25519 (portable 10-limb C99, zero deps):** `0.19 ms KeyGen / 0.20 ms Sign / 0.42 ms Verify` (RFC 8032 §7.1 verified)
- **Side-Channel Verification:** Valgrind **`ctgrind` `0 errors / 0 contexts`** (both `gcc -O3` & `clang -O3`, SIMD + portable) and **`dudect` Welch's t-test** passing all 12 primitive & full-scheme checks (`max|t| <= 2.59`, `--selftest` `|t| > 2000`).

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

### Ecosystem Bindings (Phase 3 — All Verified Against Normative JSON KATs)
```bash
# Rust #![no_std] crate + RustCrypto `signature` traits
(cd bindings/rust && cargo check --no-default-features && cargo test --all-features)

# Native Python wheel (CPython C-API with GIL release & runtime SIMD)
(cd bindings/python && pip install . && python3 -m unittest discover -s tests -v)

# Freestanding WebAssembly (@polaron-pqc/wasm — 133 KB zero-libc .wasm, Node.js & Browsers)
make -C bindings/wasm test

# Go crypto.Signer package (zero external Go deps, -race tested)
make -C bindings/go test

# CMake + pkg-config + PQClean clean export + Loadable OpenSSL 3.0 Provider
cmake -S c -B c/build && cmake --build c/build -j && ctest --test-dir c/build --output-on-failure
python3 bindings/pqclean/export_pqclean.py --verify
make -C bindings/openssl3 test
```

### Run Research, Security Estimator, Quasicrystal Audit & Cryptanalysis Challenges (Phase 4)
```bash
# Reproducible NIST Category 1 / 3 / 5 algebraic & VOLEitH security estimator
python3 research/security_estimator.py --verify

# Empirical spectral, MinRank & exact degree-3 Macaulay quasicrystal audit
python3 research/quasicrystal.py --verify

# Public cryptanalysis challenge suite & Tier-0 baseline MQ solvers
python3 challenges/generate_challenges.py --check
python3 challenges/baseline_solvers.py

# Legacy physics red-team & VOLEitH prototype benchmarks
python3 research/experiments.py
python3 research/benchmark_v2.py
```

### Verify Lean 4 Machine-Checked Proofs (Phase 5 — Zero `sorry`, Zero `native_decide`)
```bash
# Requires elan (https://github.com/leanprover/elan)
cd formal
lake exe cache get
lake build
lake env lean scripts/PrintAxioms.lean
```

---

## Repository Structure

```text
polaron/
├── .github/workflows/ci.yml       # CI: x86_64 + ARM64, ctgrind, dudect, ASan/UBSan/TSan, libFuzzer, all bindings, Lean 4
├── README.md
├── SPEC.md                        # Byte-exact normative specification (v0.2: 128f, 128s, hybrids)
├── SECURITY.md                    # Threat model, side-channel guarantees, hybrid guidance
├── LICENSE-MIT / LICENSE-APACHE   # Dual open-source license
├── formal/                        # Phase 5–6 Lean 4 + Mathlib machine-checked proofs (28 theorems, 0 sorry / 0 native_decide)
│   ├── README.md                  # Verification scope, theorem-to-spec mapping, build/audit instructions
│   ├── lean-toolchain / lakefile.toml / lake-manifest.json
│   ├── PolaronFormal/             # Barrett, GF2_136, VoleCompleteness, VoleSoundness, HybridCombiner, Fields, Challenge
│   └── scripts/PrintAxioms.lean   # Automated CI axiom audit enforcing standard axioms only
├── playground/                    # Live browser WASM workbench + 19-challenge verifier & Tier-0 solver (GitHub Pages)
│   ├── index.html / styles.css / app.js / challenges_verifier.js / test_challenges_verifier.mjs / Makefile
├── docs/
│   └── EXPLAINER_VIDEO_SCRIPT.md  # Full 22-minute fundamentals-to-silicon explainer script
├── paper/                         # ePrint technical manuscript & formal ROM/QROM/Hybrid/Lean 4 proofs
│   ├── polaron_eprint.pdf         # Compiled ready-to-read ePrint PDF (v0.3)
│   ├── polaron_eprint.tex         # Publication-ready LaTeX ePrint manuscript
│   ├── POLARON_PAPER.md           # GitHub-renderable companion manuscript
│   └── references.bib             # BibTeX bibliography
├── challenges/                    # Public scaled-down MQ & quasicrystal cryptanalysis challenge suite
│   ├── README.md                  # Rules, 19-challenge table across 3 tracks, quickstart
│   ├── challenges.json            # Deterministic challenge fixtures (F_251, Pauli F_2, lifted quasicrystal)
│   ├── generate_challenges.py     # Reproducible challenge generator (--check verified in CI)
│   ├── verify_solution.py         # Standalone witness verifier checking G(s) == v
│   └── baseline_solvers.py        # Gray-code F_2 & Hybrid Deg-3 Macaulay XL F_251 reference solvers
├── c/                             # Zero-dependency constant-time C99 core (libpolaron)
│   ├── Makefile / CMakeLists.txt  # Per-TU SIMD, portable, CTest, pkg-config, ctgrind, dudect, ASan/UBSan/TSan, libFuzzer
│   ├── include/polaron.h          # Public 3-function C ABI (128f, 128s, Ed25519+Polaron hybrids)
│   ├── src/ct_verify.h            # Zero-cost CT compiler barriers & optional ctgrind annotations
│   ├── src/cpu_features.{h,c}     # Thread-safe atomic runtime CPUID feature detection (AVX2/AES-NI/PCLMULQDQ)
│   ├── src/keccak.{h,c}           # Fast unrolled FIPS-202 SHA3-256 & SHAKE256
│   ├── src/keccak_x4.{h,c}        # 4-way FIPS-202 sponge + AVX2 permutation (keccak_x4_avx2.c)
│   ├── src/polaron_arith.{h,c}    # Constant-time F_251 dot, leaf acc & oblivious compaction (+ AVX2)
│   ├── src/aes128.{h,c}           # Constant-time full-bitsliced AES-128 (+ AES-NI)
│   ├── src/gf2_136.{h,c}          # Constant-time GF(2^136) arithmetic (+ PCLMULQDQ; bit-exact verified in Lean 4)
│   ├── src/sha512.{h,c}           # Standalone FIPS 180-4 SHA-512 in portable C99
│   ├── src/ed25519.{h,c}          # Standalone constant-time RFC 8032 Ed25519 (strict canonical + torsion rejection)
│   ├── src/polaron128f.c          # Polaron-128f: Barrett + F_{251^17} + oblivious CT VOLEitH
│   ├── src/polaron128s.c          # Polaron-128s: Pauli F_2 + AES-128 MMO + GF(2^136) (+ AVX2)
│   ├── src/polaron_hybrid.c       # Ed25519 + Polaron-128f / Polaron-128s composite wrappers
│   └── tests/                     # KAT, SIMD cross-checks, Valgrind ctgrind, dudect, stress, TSan, and libFuzzer suites
├── bindings/                      # Phase 3 Ecosystem Bindings (wrapping libpolaron C99 core)
│   ├── rust/                      # #![no_std] polaron-sys + polaron-pqc (Drop zeroize + RustCrypto signature)
│   ├── python/                    # Native CPython C-API wheel (polaron-pqc, GIL release, PEP 561)
│   ├── wasm/                      # Zero-libc freestanding wasm32 module + ESM/TS package (@polaron-pqc/wasm)
│   ├── go/                        # Idiomatic Go crypto.Signer package (cgo, zero external Go deps)
│   ├── pqclean/                   # Self-contained PQClean clean-directory exporter & KAT verifier
│   └── openssl3/                  # Dynamically loadable OpenSSL 3.0 provider (polaron_provider.so)
├── reference_py/
│   ├── polaron_128f.py            # Clean readable Polaron-128f Python reference
│   ├── polaron_128s.py            # Clean readable Polaron-128s Python reference
│   ├── polaron_hybrid.py          # Pure-Python RFC 8032 Ed25519 + Polaron hybrid reference
│   ├── generate_kats.py           # Deterministic Polaron-128f KAT generator
│   ├── generate_kats_128s.py      # Deterministic Polaron-128s KAT generator
│   └── generate_kats_hybrid.py    # Deterministic Hybrid Composite KAT generator
├── research/                      # Security estimator, quasicrystal audit, physics/red-team prototypes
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
  - [x] **Milestone 3 (Hybrid Wrapper):** Built-in zero-dependency constant-time RFC 8032 **Ed25519 + Polaron-128f / Polaron-128s** non-separable PK-bound composite wrappers (**96–120 B PK**, **4,019–4,427 B sig**, **0.76–0.79 ms KeyGen / 5.33–6.20 ms Sign / 3.00–5.07 ms Verify**), normative `SPEC.md` §5, Python reference, JSON KATs, and RFC 8032 / stripping verification.
  - [x] **Milestone 4 (Side-Channel CI):** Zero-cost `-O3` compiler barriers (`ct_verify.h`), AVX2/portable oblivious left-packing compaction (`polaron_compact_lt251_136`), automated **Valgrind `ctgrind` (`0 errors / 0 contexts`)**, and **Welch's t-test (`dudect`)** statistical timing CI across both `gcc` and `clang`.
- [x] **Phase 3 (Ecosystem Bindings — Complete):**
  - [x] **Rust `#![no_std]` Workspace (`bindings/rust/`):** Zero-dependency `polaron-sys` + `#![no_std]` `polaron-pqc` with automatic `Drop` zeroization and optional RustCrypto `signature` + `rand_core` (`Signer`, `RandomizedSigner`, `Verifier`, `Keypair`, `SignatureEncoding`) traits.
  - [x] **Python Native Wheel (`bindings/python/`):** PEP 517 `polaron-pqc` CPython C-API extension with per-TU x86_64 SIMD, GIL release (`Py_BEGIN_ALLOW_THREADS`), PEP 561 typing, and OS CSPRNG hedged defaults.
  - [x] **WebAssembly Package (`bindings/wasm/`):** Zero-Emscripten / zero-libc freestanding 136 KB `polaron.wasm` + isomorphic Node.js/Browser ESM & TypeScript package (`@polaron-pqc/wasm`) with auto-zeroizing linear-memory scratch arena.
  - [x] **Go `crypto.Signer` (`bindings/go/`):** Zero-dependency Go package implementing `crypto.Signer`, `PublicKey.Equal`, constant-time key comparison, and `Zeroize()`, verified with `go test -race`.
  - [x] **C Packaging, PQClean & OpenSSL 3.0 Provider (`c/CMakeLists.txt`, `bindings/pqclean/`, `bindings/openssl3/`):** CMake static/shared + `pkg-config` (`polaron.pc`) + CTest, self-contained PQClean clean-directory exporter/verifier, and loadable `polaron_provider.so` verified via `openssl list` & `EVP_PKEY` KAT tests.
- [x] **Phase 4 (Public Cryptanalysis & Quasicrystal Research — Complete):**
  - [x] **Reproducible Security Estimator (`research/security_estimator.py`):** Exact Hilbert series, Hybrid F4/F5, Block-Wiedemann XL, Joux–Vitse Crossbred, Dinur, BooleanSolve, quantum Grover hybrids, and VOLEitH soundness across NIST Categories 1, 3, and 5.
  - [x] **Draft ePrint Paper & Formal QROM Proofs (`paper/polaron_eprint.tex`, `paper/POLARON_PAPER.md`, `paper/references.bib`):** Complete technical manuscript with formal VOLEitH soundness, QROM EUF-CMA reduction, and Non-Separable Hybrid Combiner theorems.
  - [x] **Public Cryptanalysis Challenge Suite (`challenges/`):** 19 scaled MQ instances across unstructured $\mathbb{F}_{251}$, Pauli $\mathbb{F}_2$, and lifted quasicrystal tracks with standalone verifier and Tier-0 reference solvers (Gray-code $\mathbb{F}_2$ & Hybrid Deg-3 Macaulay XL over $\mathbb{F}_{251}$).
  - [x] **Aperiodic Quasicrystal Tensor Research (`research/quasicrystal.py`):** Empirical spectral (DFT PAPR), bilinear MinRank, and exact degree-3 Macaulay rank audit exposing periodic syzygy drops & raw linear quasicrystal MinRank collapse while establishing nonlinearly lifted Fibonacci quasicrystals as an open cryptanalysis target.
- [x] **Phase 5 (Lean 4 Machine Verification — Complete):**
  - [x] **Bit-Level C99 Constant-Time Barrett Verification (`formal/PolaronFormal/Barrett.lean`):** Machine-checked exact correctness of `ct_mod251_u32` across all $2^{32}$ `UInt32` values, `ct_add251`, `ct_sub251`, and no-overflow bounds (pure Lean 4 core).
  - [x] **VOLEitH Completeness & Soundness (`formal/PolaronFormal/VoleCompleteness.lean`, `VoleSoundness.lean`):** Polar bilinear identity over any commutative ring & char-2 specialization, exact random linear combination zero-count ($|K|^{m-1}$), degree-2 root bound ($\le 2$), and exact rational union bounds (`128f < 59/2^139`, `128s = 769/2^144 < 1/2^134`).
  - [x] **Non-Separable Hybrid Combiner (`formal/PolaronFormal/HybridCombiner.lean`):** Domain/PK transcript separation, exact EUF-CMA reduction, and finite-sample-space bound $\Pr[\text{Forge}_{\text{hyb}}] \le \min(\Pr[\text{Forge}_{\text{Ed}}], \Pr[\text{Forge}_{\text{PQ}}]) + \Pr[\text{HashColl}]$.
  - [x] **Pure-Kernel Extension Field Irreducibility (`formal/PolaronFormal/Fields.lean`):** General Rabin Irreducibility Theorem over `ZMod q` and pure-kernel irreducibility + cardinality proofs for both $K_{128f} = \mathbb{F}_{251}[X]/(X^{17}+X+14)$ ($251^{17}$) and $K_{128s} = \mathbb{F}_2[X]/(X^{136}+X^5+X^3+X^2+1)$ ($2^{136}$), enforced in CI by `formal/scripts/PrintAxioms.lean` with zero `sorry` and zero `native_decide`.
- [x] **Phase 6 (Bit-Exact `GF(2^136)` Lean 4 Proofs, Sanitizer/Fuzz/ARM64 Hardening & Live Challenge Explorer — Complete):**
  - [x] **Bit-Exact C99 `GF(2^136)` Verification (`formal/PolaronFormal/GF2_136.lean`):** Machine-checked equivalence of `bmul32` (4-bit spaced carryless multiply), 64-bit & 3-limb Karatsuba, 5-step bit-spreading `spread32`, unconditional 320-bit `reduce_271_portable`, and deferred-reduction `gf2_136_inner_prod_portable` against Mathlib's `AdjoinRoot` field (**28 total headline theorems**, zero `sorry`, zero `native_decide`).
  - [x] **Sanitizers, libFuzzer, Concurrency & Native ARM64 CI (`.github/workflows/ci.yml`):** Full ASan/UBSan (`gcc`/`clang` × SIMD/portable), 8-thread cold-start TSan, Clang libFuzzer, Ed25519 small-order torsion rejection, binding stress suites, and native `ubuntu-24.04-arm` CI (**19/19 checks**).
  - [x] **In-Browser Challenge Explorer (`playground/`):** Interactive 19-challenge workbench on GitHub Pages with bit-exact zero-dependency JS witness verification across all 3 tracks (including `Quasicrystal-lifted`) and live in-browser Tier-0 warm-up solvers.

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
