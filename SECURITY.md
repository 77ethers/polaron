# Security Policy — Polaron (`v0.1-experimental`)

## Experimental Warning

> **DO NOT deploy Polaron standalone in high-stakes production systems yet.**
>
> `Polaron v0.1` is **experimental, research-grade cryptography**. Until it has undergone independent academic cryptanalysis, formal QROM proof review, and third-party side-channel audits, any production or testnet usage **MUST** pair Polaron in a **Hybrid Composite Scheme** (e.g. `Ed25519 + Polaron-128f`, where verification succeeds only if *both* signatures verify).

---

## Cryptographic Basis & Honest Attribution

- **Conservative Baseline (`Polaron-128f` / `Polaron-128s`):** Security reduces directly to the hardness of **unstructured Multivariate Quadratic (MQ) systems** over finite fields ($\mathbb{F}_{251}$ and $\mathbb{F}_2$), combined with FIPS-202 (`SHA3-256` / `SHAKE256`) and **VOLE-in-the-Head (VOLEitH)**—the same foundational family as NIST Round 2 Additional Signatures candidate MQOM.
- **No Hidden Trapdoor:** Unlike broken Oil-and-Vinegar schemes (e.g., Rainbow), Polaron uses zero algebraic trapdoor structure in its public quadratic maps.
- **No Hidden Periodicity:** Immune to Shor's Quantum Fourier Transform attack.

---

## Side-Channel & Implementation Hardening (`libpolaron` C99)

Implemented in `c/src/polaron128f.c`:
- **No variable-time division (`% 251`):** All modular arithmetic uses branchless 64-bit Barrett reduction (`ct_mod251_u32`).
- **No secret-dependent branches** in base-field or extension-field ($\mathbb{F}_{251^{17}}$) arithmetic.
- **Constant-time verification checks:** Digest comparisons (`ct_memcmp`) and canonical `< 251` checks (`ct_check_canonical`) execute in constant time.
- **Explicit zeroization:** Sensitive stack buffers (`s`, GGM tree nodes, `u_trees`, `V_trees`) are scrubbed via volatile `polaron_zeroize()` before returning.
- **Hedged deterministic signing:** `sig_salt` binds both `sk_seed` and fresh `opt_rand`, preventing nonce-reuse disasters under poor RNGs while mitigating fault attacks.

### Remaining Security Milestones (Phase 2–4)
- Automated `ctgrind` / Valgrind taint checking and `dudect` timing CI on x86_64 and ARM64.
- Reproducible algebraic attack estimator (`Hybrid F4/F5`, `Block-Wiedemann XL`, `Crossbred`, `Grover-F4`) validating exact NIST Level-1/3/5 parameter margins.
- Public cryptanalysis challenge suite (`/challenges/`) inviting attacks on scaled-down crystal instances.
