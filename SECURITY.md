# Security Policy — Polaron (`v0.2-experimental`)

## Experimental Warning

> **DO NOT deploy Polaron standalone in high-stakes production systems yet.**
>
> `Polaron v0.2` is **experimental, research-grade cryptography**. Until it has undergone independent academic cryptanalysis, formal QROM proof review, and third-party side-channel audits, any production or testnet usage **MUST** use the built-in **Hybrid Composite APIs** (`polaron_hybrid_128f_*` or `polaron_hybrid_128s_*`, combining standalone RFC 8032 Ed25519 with Polaron so verification succeeds *if and only if* both signatures verify).

---

## Cryptographic Basis & Honest Attribution

- **Conservative Baseline (`Polaron-128f` / `Polaron-128s`):** Security reduces directly to the hardness of **unstructured Multivariate Quadratic (MQ) systems** over finite fields ($\mathbb{F}_{251}$ and $\mathbb{F}_2$), combined with FIPS-202 (`SHA3-256` / `SHAKE256`), FIPS-197 AES-128 (in `Polaron-128s`), and **VOLE-in-the-Head (VOLEitH)**—the same foundational family as NIST Round 2 Additional Signatures candidate MQOM.
- **No Hidden Trapdoor:** Unlike broken Oil-and-Vinegar schemes (e.g., Rainbow), Polaron uses zero algebraic trapdoor structure in its public quadratic maps.
- **No Hidden Periodicity:** Immune to Shor's Quantum Fourier Transform attack.
- **Built-In Non-Separable Hybrid Composites (`SPEC.md` §5):** `polaron_hybrid_128f_*` and `polaron_hybrid_128s_*` derive independent Ed25519 and Polaron sub-seeds from a single 32-byte master seed via domain-separated `SHAKE256`, bind `DOMAIN_LABEL || pk_hybrid || SHA3-256("POLARON-HYBRID-MSG" || msg)` inside **both** component signatures (preventing cross-protocol stripping and key-substitution attacks), and enforce strict canonical RFC 8032 Ed25519 verification (`S < L`, `y < p`, `!(x == 0 && sign == 1)`, exact `[S]B == R + [k]A`) AND Polaron verification.

---

## Side-Channel & Implementation Hardening (`libpolaron` C99)

Implemented in `c/src/polaron128f.c`, `c/src/polaron128s.c`, `c/src/aes128.c`, `c/src/gf2_136.c`, `c/src/sha512.c`, `c/src/ed25519.c`, and `c/src/polaron_hybrid.c`:
- **No variable-time division (`% 251`):** All modular arithmetic in `Polaron-128f` uses branchless 64-bit Barrett reduction (`ct_mod251_u32`).
- **Zero rejection sampling in `Polaron-128s`:** All $\mathbb{F}_2$ witness bits and leaf vectors are uniform byte strings, eliminating rejection-sampling timing channels by construction.
- **Zero secret-dependent lookup tables:** Portable AES-128 uses full-bitsliced 64-bit $\text{GF}(2^8)$ arithmetic (`aes128.c`, zero S-box tables), portable $\text{GF}(2^{136})$ uses branchless `bmul32` carryless multiplication (`gf2_136.c`), Four-Russians tables in `Polaron-128s` operate strictly on **public** crystal rows (`H`, `J`) and public `gamma_k`, and built-in RFC 8032 Ed25519 (`ed25519.c`) uses 10-limb radix-$2^{25.5}$ $\mathbb{F}_p$ arithmetic with a 4-bit full-linear-scan branchless table select (`pt_select16`).
- **No secret-dependent branches** in base-field, $\mathbb{F}_{251^{17}}$, $\text{GF}(2^{136})$, Ed25519 scalar multiplication, or Pauli conductivity / polar-form evaluation.
- **Constant-time verification checks:** Digest comparisons (`ct_memcmp`) and canonical checks (`< 251`, `S < L`, `y < p`) execute in constant time.
- **Explicit zeroization:** Sensitive stack buffers (`s`, derived hybrid sub-seeds, Ed25519 scalars/nonces/window tables, SHA-512 state, AES GGM round keys, GGM tree nodes, `u_trees`, `V_trees`/`V_planes`) are scrubbed via volatile `polaron_zeroize()` before returning.
- **Hedged deterministic signing:** `sig_salt` binds both `sk_seed` and fresh `opt_rand`, preventing nonce-reuse disasters under poor RNGs while mitigating fault attacks.

### Remaining Security Milestones (Phase 2–4)
- Automated `ctgrind` / Valgrind taint checking and `dudect` timing CI on x86_64 and ARM64.
- Reproducible algebraic attack estimator (`Hybrid F4/F5`, `Block-Wiedemann XL`, `Crossbred`, `Grover-F4`) validating exact NIST Level-1/3/5 parameter margins.
- Public cryptanalysis challenge suite (`/challenges/`) inviting attacks on scaled-down crystal instances.
