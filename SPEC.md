# Polaron Specification (`v0.1-draft`)

> **Status:** Experimental Draft — Reference Python (`reference_py/polaron_128f.py`) and Portable Constant-Time C99 (`c/src/polaron128f.c`) are cross-verified bit-for-bit against `test_vectors/polaron128f_kat.json`.

---

## 1. Overview & Mathematical Classification

**Polaron** is a post-quantum digital signature family inspired by **anisotropic electrical transport in defect-doped crystals** (where localized electrons form small polarons and interact via long-range Coulomb repulsion to modulate directional conductivity).

Mathematically, Polaron's conservative baseline (`Polaron-128f`, `Polaron-128s`) instantiates **unstructured Multivariate Quadratic (MQ) one-way functions** compiled into zero-knowledge signatures via **VOLE-in-the-Head (VOLEitH)** and the Fiat–Shamir transform (same cryptographic family as NIST Round 2 Additional Signatures candidate MQOM). It has:
- **No hidden abelian periodicity** (immune to Shor's algorithm / QFT).
- **No secret algebraic trapdoor** (immune to Rainbow-style MinRank / Oil-and-Vinegar attacks).
- **Compact public keys** (`64–88` bytes) and **3.9–4.3 KB** signatures.

---

## 2. Parameter Sets

| Parameter Set | Status | Base Field | Extension Field $\mathbb{K}$ | Sites $N$ | Axes $m$ | GGM Trees $\tau$ | SK | PK | Signature | One-Shot Soundness |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`Polaron-128f`** | **Implemented (Py + C99)** | $\mathbb{F}_{251}$ | $\mathbb{F}_{251}[X]/(X^{17}+X+14)$ | 56 | 56 | 17 (250 leaves) | 32 B | **88 B** | **4,363 B** | **133.9 bits** |
| `Polaron-128s` | Planned (Phase 2) | $\mathbb{F}_2$ (Pauli) | $\mathbb{F}_2[X]/(X^{136}+X^5+X^3+X^2+1)$ | 256 | 256 | 17 (256 leaves) | 32 B | **64 B** | **~3,904 B** | **135.0 bits** |

---

## 3. Normative Specification: `Polaron-128f` (`v0.1`)

### 3.1 Constants
- `Q = 251` (prime modulus; each base-field element is canonically encoded as a single byte in `[0, 250]`).
- `N = 56`, `M = 56`, `NUM_PAIRS = N * (N + 1) / 2 = 1596`.
- `TAU = 17`, irreducible polynomial $f(X) = X^{17} + X + 14 \in \mathbb{F}_{251}[X]$ ($|\mathbb{K}| = 251^{17} \approx 2^{135.5}$).
- `TREE_DEPTH = 8`, `M_LEAVES = 250` active leaves indexed `leaf ∈ {0, ..., 249}` representing nonzero field elements `p = leaf + 1 ∈ {1, ..., 250}`.
- `PAD_LEN = 18` universal consistency hash rows ($251^{18} \approx 2^{143.5}$), `MAIN_LEN = N + TAU = 73`, `VEC_LEN = MAIN_LEN + PAD_LEN = 91`.

### 3.2 Cryptographic Primitives & Rejection Sampling
All hashing and XOF expansion use **FIPS-202**:
- `SHA3-256(x)` $\to$ 32 bytes.
- `SHAKE256(x, L)` $\to$ `L` bytes.
- `SampleFq(domain, data, count, bound)`: Absorb `domain || data` into a single `SHAKE256` sponge, then squeeze bytes continuously; keep byte `b` iff `b < bound` until `count` elements are obtained.

### 3.3 Crystal Conductivity Operator
From `crystal_seed[32]`:
- `H = SampleFq("POLARON128F-V1-H", crystal_seed, 56 * 56, 251)` reshaped row-major as `H[56][56]`.
- `J = SampleFq("POLARON128F-V1-J", crystal_seed, 56 * 1596, 251)` reshaped row-major as `J[56][1596]`, ordering upper-triangular pairs `(i, j)` lexicographically for `0 <= i <= j < 56`.

For charge vector $\mathbf{s} \in \mathbb{F}_{251}^{56}$, the directional conductivity vector $G(\mathbf{s}) \in \mathbb{F}_{251}^{56}$ is:
$$G_k(\mathbf{s}) = \sum_{i=0}^{55} H_{k, i}\, s_i + \sum_{0 \le i \le j < 56} J_{k, (i, j)}\, s_i s_j \pmod{251}$$

### 3.4 Key Generation (`keygen_seed`)
Input: 32-byte secret seed `sk_seed[32]`.
1. `crystal_seed = SHAKE256("POLARON128F-V1-CSEED" || sk_seed, 32)`
2. `s = SampleFq("POLARON128F-V1-SK", sk_seed, 56, 251)`
3. `v = G(s)`
4. Output `pk[88] = crystal_seed[32] || v[56]` and `sk[32] = sk_seed[32]`.

### 3.5 Hedged Deterministic Signing (`sign_hedged`)
Inputs: `sk_seed[32]`, `msg`, `opt_rand[32]` (`0^32` for pure deterministic mode; 32 OS-CSPRNG bytes for hedged mode).
1. Recompute `(crystal_seed, s, pk)` from `sk_seed`.
2. `msg_hash = SHA3-256("POLARON128F-V1-MSG" || msg)`
3. `sig_salt = SHA3-256("POLARON128F-V1-SALT" || sk_seed || opt_rand || msg_hash)`
4. For each tree `j ∈ {0, ..., 16}`:
   - `root[j] = SHAKE256("POLARON128F-V1-ROOT" || sk_seed || sig_salt || byte(j), 16)`
   - Build 1-indexed binary heap `nodes[1..511]` via:
     `(L, R) = SHAKE256("POLARON128F-V1-GGM" || sig_salt || byte(j) || u16le(idx) || nodes[idx], 32)`
   - For each active leaf `l ∈ {0, ..., 249}` (`p = l + 1`):
     - `lc[j][l] = SHA3-256("POLARON128F-V1-LC" || sig_salt || byte(j) || byte(l) || nodes[256 + l])`
     - `r_vec = SampleFq("POLARON128F-V1-LV" || sig_salt || byte(j) || byte(l), nodes[256 + l], 91, 251)`
     - Accumulate `u_j[i] += r_vec[i]`, `V_j[i] -= p * r_vec[i]` (mod 251).
   - `tcom[j] = SHA3-256("POLARON128F-V1-TCOM" || byte(j) || lc[j][0] || ... || lc[j][249])`
5. Alignment masks:
   - `delta_0[i] = (s[i] - u_0[i]) mod 251` (`i = 0..55`)
   - `delta_align[j-1][i] = (u_0[i] - u_j[i]) mod 251` (`j = 1..16`, `i = 0..90`)
6. `h_com = SHA3-256("POLARON128F-V1-HCOM" || sig_salt || pk || msg_hash || tcom[0..16] || delta_0 || delta_align[0..15])`
7. Challenge 1: `SampleFq("POLARON128F-V1-CH1", h_com || msg_hash || pk, 18*73 + 56*17, 251)` splits into `H_prime[18][73]` and `gamma_k[56][17]`.
8. Consistency check: `u_tilde = [H_prime | I_18] u_0`, `V_tilde[j] = [H_prime | I_18] V_j`.
9. Extension-field quadratic proof in $\mathbb{K}$:
   - Mask VOLE: `u_star = u_0[56..72]`, `V_star = sum_{r=0}^{16} V_star_r * X^r in K`.
   - `A1_tilde = sum_k gamma_k * (B_k(V, s) + H_k · V) + u_star in K`
   - `A0_tilde = sum_k gamma_k * (V^T J_k V) + V_star in K`
10. `h_eval = SHA3-256("POLARON128F-V1-HEVAL" || h_com || u_tilde || V_tilde[0..16] || A1_tilde || A0_tilde)`
11. Challenge 2: `Delta[j] = SampleFq("POLARON128F-V1-DELTA", h_eval || msg_hash || pk, 17, 250)[j] + 1 ∈ {1, ..., 250}`.
12. Serialize `sig[4363]`:
    ```text
    sig_salt[32] || h_com[32] || h_eval[32] || delta_0[56] || delta_align[16*91]
    || u_tilde[18] || A1_tilde[17] || (ggm_path[128] || hidden_lc[32]) * 17
    ```

### 3.6 Verification (`verify`)
1. Reject immediately if `len(pk) != 88`, `len(sig) != 4363`, or any field byte in `v_pub`, `delta_0`, `delta_align`, `u_tilde`, or `A1_tilde` is `>= 251`.
2. Re-derive `msg_hash`, `(H_prime, gamma_k)`, and `Delta[0..16]`.
3. Reconstruct all 17 GGM trees except hidden leaf `Delta[j] - 1`, recompute `h_com'`, and verify `ct_memcmp(h_com', h_com) == 0`.
4. Compute aligned `Q_aligned[j]`, reconstruct `V_tilde'[j] = [H_prime | I_18] Q_aligned[j] - Delta[j] * u_tilde`, and assemble `Q_s`, `Q_star` in $\mathbb{K}$.
5. Compute `A0_tilde' = sum_k gamma_k * (Q_s^T J_k Q_s + Delta * H_k · Q_s - Delta^2 * v_k) + Q_star - Delta * A1_tilde` in $\mathbb{K}$.
6. Recompute `h_eval'` and accept iff `ct_memcmp(h_eval', h_eval) == 0`.

---

## 4. Soundness Bound

For any cheating prover who does not know $\mathbf{s}$ satisfying $G(\mathbf{s}) = \mathbf{v}$, the one-shot soundness error in the Random Oracle Model satisfies:
$$\varepsilon_{\text{sound}} \le \frac{16}{251^{18}} + \frac{1}{251^{17}} + \frac{2}{250^{17}} \approx 2^{-133.9}$$
Because both Challenge 1 (`H_prime, gamma_k`) and Challenge 2 (`Delta`) carry $> 133$ bits of entropy independently, the multi-round Kales–Zaverucha split-forging attack does not apply.
